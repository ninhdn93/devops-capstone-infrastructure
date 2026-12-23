'use strict';

// Run locally with node jenkins/scripts/scan-binding.test.js. No daemon required.
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const {scan, bind, createRelease} = require('./scan-binding');
const sha = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const bytes = value => Buffer.from(JSON.stringify(value));
let passed = 0;
function test(name, fn) {
    fn();
    passed++;
    console.log('PASS', name);
}

function fixture() {
    const env = {JOB_NAME: 'capstone-ci', BUILD_NUMBER: '9',
        BUILD_URL: 'https://ci.example/job/capstone-ci/9/', DOCKER_CONFIG: '/fixture'};
    const manifests = {}, summaries = {}, images = {}, reports = {};
    for (const [i, service] of ['backend', 'frontend'].entries()) {
        const prefix = service.toUpperCase();
        const gitSha = String(i + 1).repeat(40);
        const repo = 'ghcr.io/ninhdn93/capstone-' + service;
        const image = 'capstone-' + service + ':' + gitSha;
        const configDigest = 'sha256:' + sha(service);
        manifests[service] = bytes({schemaVersion: 2,
            mediaType: 'application/vnd.oci.image.manifest.v1+json',
            config: {digest: configDigest}, layers: [{digest: 'sha256:' + sha('layer')}]});
        const digest = 'sha256:' + sha(manifests[service]);
        const reference = repo + '@' + digest;
        images[service] = {gitSha, tag: repo + ':' + gitSha, reference, digest,
            configDigest, platform: 'linux/amd64'};
        reports[service] = {SchemaVersion: 2, ArtifactType: 'container_image', ArtifactName: image,
            Metadata: {ImageID: configDigest}, Results: [{Target: 'test-only-report-target'}]};
        summaries[service] = scan(service, gitSha, (cmd, args, options) => {
            assert.equal(cmd, 'docker');
            assert.equal(options.shell, false);
            assert.equal(args.at(-1), image);
            for (const [flag, value] of Object.entries({'--severity':'HIGH,CRITICAL',
                '--exit-code':'1', '--format':'json', '--scanners':'vuln', '--image-src':'docker'})) {
                assert.equal(args[args.indexOf(flag) + 1], value);
            }
            return {status: 0, stdout: bytes(reports[service])};
        });
        env[prefix + '_SCAN_SUMMARY'] = JSON.stringify(summaries[service]);
        env[prefix + '_GIT_SHA'] = gitSha;
        env[prefix + '_DIGEST'] = digest;
        env[prefix + '_REFERENCE'] = reference;
        env['GHCR_' + prefix + '_IMAGE'] = images[service].tag;
    }
    const release = {schemaVersion: 1, jobName: env.JOB_NAME, buildNumber: env.BUILD_NUMBER,
        buildUrl: env.BUILD_URL, images};
    return {env, release, manifests, summaries, reports,
        verify: () => bind(bytes(release), manifests, summaries, env)};
}

test('Both services bound to exact bytes, without raw findings or authorization', () => {
    const f = fixture(), proof = f.verify();
    assert.equal(proof.releaseSha256, sha(bytes(f.release)));
    assert.equal(proof.deploymentAuthorized, false);
    assert.equal(proof.images.frontend.reportDigest, 'sha256:' + sha(bytes(f.reports.frontend)));
    assert.ok(!JSON.stringify(proof).includes('test-only-report-target'));
});
for (const [name, change, code] of [
    ['Different build', f => f.env.BUILD_NUMBER = '10', /CONTEXT/],
    ['Missing service', f => delete f.release.images.frontend, /CONTEXT/],
    ['Different revision', f => f.env.BACKEND_GIT_SHA = 'b'.repeat(40), /MANIFEST/],
    ['Wrong repository', f => f.release.images.frontend.reference = 'other', /MANIFEST/],
    ['Manifest byte drift', f => f.manifests.backend = Buffer.concat([f.manifests.backend, Buffer.from(' ')]), /MANIFEST/],
    ['Config substitution', f => f.release.images.backend.configDigest = f.release.images.frontend.configDigest, /OCI/],
    ['Cross-service summary', f => f.summaries.backend = f.summaries.frontend, /SCAN_CONFIG/],
    ['Tag reused for another image', f => f.summaries.backend.imageId = f.summaries.frontend.imageId, /SCAN_CONFIG/],
    ['Missing report digest', f => delete f.summaries.backend.reportDigest, /SCAN_CONFIG/]
]) test(name, () => {
    const f = fixture();
    change(f);
    assert.throws(f.verify, code);
});
for (const [name, change, code] of [
    ['Scanner exit 1', (r, p) => p.status = 1, /GATE/],
    ['Timeout', (r, p) => p.signal = 'SIGTERM', /GATE/],
    ['Wrong target', r => r.ArtifactName = 'unexpected', /ARTIFACT/],
    ['Missing image identity', r => delete r.Metadata, /SCAN_ID/],
    ['Empty scan', r => r.Results = [], /RESULTS/],
    ['Reported vulnerability', r => r.Results[0].Vulnerabilities = [{}], /RESULTS/]
]) test(name, () => {
    const f = fixture(), r = f.reports.backend, p = {status: 0};
    change(r, p);
    assert.throws(() => scan('backend', f.env.BACKEND_GIT_SHA,
        () => ({...p, stdout: bytes(r)})), code);
});
test('Reject malformed scanner JSON', () => {
    assert.throws(() => scan('backend', 'a'.repeat(40),
        () => ({status: 0, stdout: Buffer.from('invalid')})), /INVALID_JSON/);
});
test('Pipeline invokes both scans and archives both artifacts', () => {
    const pipeline = fs.readFileSync(__dirname + '/../Jenkinsfile', 'utf8');
    for (const service of ['backend', 'frontend']) {
        assert.ok(pipeline.includes('node jenkins/scripts/scan-binding.js ' + service));
    }
    const artifactsPosition=pipeline.indexOf("artifacts: 'release-images.json,scan-binding.json'");
    assert.ok(artifactsPosition>0);
    const position = pipeline.indexOf('node jenkins/scripts/scan-binding.js release');
    const releaseArchive=pipeline.lastIndexOf('archiveArtifacts(',artifactsPosition);
    assert.ok(position>0&&position<releaseArchive);
    // Raw scans are archived before publication; release artifacts still cannot
    // be archived before exact release/binding generation.
    assert.ok(pipeline.indexOf('*.trivy.json')<pipeline.indexOf("stage('GHCR Image Push')"));
    assert.ok(pipeline.includes('node jenkins/scripts/scan-evidence.js manifests'));
});
function mockFiles(f, files) {
    return {
        readFileSync(path) {
            const name = path.match(/^\/fixture\/(backend|frontend)\.json$/)[1];
            return f.manifests[name];
        },
        writeFileSync(path, content) { files[path] = content; }
    };
}
test('Release command binds both files without writing to disk', () => {
    const f = fixture(), files = {};
    createRelease(f.env, mockFiles(f, files));
    const artifact = files['release-images.json'];
    assert.deepEqual(JSON.parse(artifact).images, f.release.images);
    assert.equal(JSON.parse(files['scan-binding.json']).releaseSha256, sha(artifact));
});
test('No artifact emitted when scan metadata is missing or mismatched', () => {
    const f = fixture(), files = {};
    for (const value of ['', f.env.FRONTEND_SCAN_SUMMARY]) {
        f.env.BACKEND_SCAN_SUMMARY = value;
        assert.throws(() => createRelease(f.env, mockFiles(f, files)), /INVALID_JSON|SCAN_CONFIG/);
        assert.deepEqual(files, {});
    }
});
const contracts = require('./adapters/contracts');
const {createRuntimeObserver} = require('./adapters/preflight');
const {EXPECTED_ENGINE} = require('./adapters/command-runner');

function observation(onRead = () => {}, registryRequest, extraOutput = () => undefined, readApproval) {
    const f = fixture(), files = {};
    const buildStartedAt = Date.now() - 1000;
    createRelease(f.env, mockFiles(f, files));
    const releaseBytes = files['release-images.json'];
    const bindingBytes = files['scan-binding.json'];
    const images = {...contracts.INFRASTRUCTURE, backend: f.env.BACKEND_REFERENCE,
        frontend: f.env.FRONTEND_REFERENCE};
    const expectedRuntime = {};
    for (const name of contracts.SERVICES) {
        expectedRuntime[name] = [sha(name), images[name].split('@')[1],
            '2026-01-01T00:00:00Z', '0', 'running'].join('|');
    }
    const input = {context: {authorizationId: 'AUTH-DEV-DEPLOY-TEST',
        releaseSha256: sha(releaseBytes), buildNumber: f.env.BUILD_NUMBER},
        currentImages: {...images}, targetImages: images, expectedRuntime};
    const evidence = {releaseBytes, bindingBytes, bindingSha256: sha(bindingBytes),
        manifests: f.manifests,
        envText: contracts.SERVICES.map(k => k.toUpperCase() + '_IMAGE=' + images[k]).join('\n'),
        build: {jobName: f.env.JOB_NAME, buildNumber: f.env.BUILD_NUMBER, buildUrl: f.env.BUILD_URL,
            backendSha: f.env.BACKEND_GIT_SHA, frontendSha: f.env.FRONTEND_GIT_SHA, buildStartedAt}};
    const calls = [];
    const observer = createRuntimeObserver({execute(operation, {service, reference}) {
        calls.push(operation);
        onRead(operation);
        const d = reference?.split('@')[1];
        const output = {
            ENGINE_ID: EXPECTED_ENGINE, SERVER_VERSION: '29.9.2', STORAGE_DRIVER: 'overlayfs',
            DRIVER_STATUS: '[["driver-type","io.containerd.snapshotter.v1"]]',
            NETWORK_IDENTITY: '954bf2e489510dd0ebe9a0dc5ac494bd563ae902bbe72e272abf1465c42eb988',
            VOLUME_IDENTITY: 'capstone-dev_postgres_dev_data', COMPOSE_VERSION: '5.6.1',
            CONTAINER_IDENTITY: expectedRuntime[service], CONTAINER_HEALTH: 'healthy',
            IMAGE_IDENTITY: [d,'linux','amd64',d,'application/vnd.oci.image.manifest.v1+json'].join('|'),
            IMAGE_REPODIGESTS: JSON.stringify([reference])
        }[operation] ?? extraOutput(operation, service, expectedRuntime);
        return {operation, output, readOnly: true, exitCode: 0, deploymentAuthorized: false};
    }}, registryRequest, readApproval);
    return {input, evidence, observer, calls, verify: () => observer.observeWithEvidence(input, evidence)};
}

test('Legacy observer preserves seven pending requirements', () => {
    const f = observation();
    const result = f.observer.observe(f.input);
    assert.equal(result.pendingEvidence.length, 7);
    assert.equal(result.releaseBytesVerified, false);
    assert.equal(result.deploymentAuthorized, false);
});
test('Consistent evidence binds bytes but cannot authorize a deployment', () => {
    const result = observation().verify();
    assert.equal(result.scanBindingMatched, true);
    assert.equal(result.releaseBytesVerified, true);
    assert.equal(result.scanIdentityVerified, false);
    assert.equal(result.registryContentVerified, false);
    assert.equal(result.deploymentEligibility, 'BLOCKED');
    assert.equal(result.deploymentAuthorized, false);
    assert.equal(result.pendingEvidence.length, 6);
    assert.ok(result.pendingEvidence.includes('SCAN_IDENTITY_BINDING'));
    assert.ok(!result.pendingEvidence.includes('RELEASE_BYTES_BINDING'));
});
for (const [name, change, error] of [
    ['Missing evidence', e => delete e.bindingBytes, /INVALID_RELEASE_EVIDENCE/],
    ['Wrong release bytes', e => e.releaseBytes = Buffer.from('bad'), /RELEASE_BYTES_MISMATCH/],
    ['Wrong evidence hash', e => e.bindingSha256 = '0'.repeat(64), /BINDING_BYTES_MISMATCH/],
    ['Wrong build', e => e.build.buildNumber = '10', /BUILD_CONTEXT_MISMATCH/],
    ['Wrong checkout', e => e.build.frontendSha = 'a'.repeat(40), /CHECKOUT_REVISION_MISMATCH/],
    ['Wrong target', (e, i) => i.targetImages.backend = i.targetImages.backend.split('@')[0] +
        '@sha256:' + sha('other'), /RELEASE_TARGET_MISMATCH/],
    ['Manifest substitution', e => e.manifests.backend = e.manifests.frontend, /RELEASE_MANIFEST_MISMATCH/],
    ['Expired release', (e, i) => {
        const r = JSON.parse(e.releaseBytes);
        e.build.buildStartedAt = Date.now() - 2000000;
        r.createdAt = new Date(Date.now() - 1000000).toISOString();
        e.releaseBytes = bytes(r);
        i.context.releaseSha256 = sha(e.releaseBytes);
    }, /RELEASE_TIMESTAMP_OUTSIDE_WINDOW/],
    ['Forged authorization with recomputed checksum', e => {
        const proof = JSON.parse(e.bindingBytes);
        proof.deploymentAuthorized = true;
        e.bindingBytes = Buffer.from(JSON.stringify(proof, null, 2) + '\n');
        e.bindingSha256 = sha(e.bindingBytes);
    }, /SCAN_BINDING_MISMATCH/]
]) test(name + ' rejected before runtime reads', () => {
    const f = observation();
    change(f.evidence, f.input);
    assert.throws(f.verify, error);
    assert.equal(f.calls.length, 0);
});

test('Fail closed if release expires during observation', () => {
    const now = Date.now;
    const f = observation(() => { Date.now = () => now() + 16 * 60 * 1000; });
    try {
        assert.throws(f.verify, /RELEASE_TIMESTAMP_OUTSIDE_WINDOW/);
        assert.ok(f.calls.length > 0);
    } finally {
        Date.now = now;
    }
});
console.log(passed + ' tests passed');
module.exports = {passed, observation};
