'use strict';

const {createHash} = require('node:crypto');
const jobPolicy = require('./job-policy');
const scanner = 'aquasec/trivy@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb';
const services = ['backend', 'frontend'];
const severity = 'HIGH,CRITICAL';
const encode = value => Buffer.from(JSON.stringify(value, null, 2) + '\n');
const digest = value => 'sha256:' + createHash('sha256').update(value).digest('hex');

function check(ok, code) {
    if (!ok) throw new Error(code);
}

function parse(bytes) {
    try {
        return JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(bytes));
    } catch {
        throw new Error('INVALID_JSON_BYTES');
    }
}

function target(service, revision) {
    check(services.includes(service) && typeof revision === 'string' &&
        /^[0-9a-f]{40}$/.test(revision), 'INVALID_SCAN_TARGET');
    return 'capstone-' + service + ':' + revision;
}

// Only the summary goes to Jenkins. Never print scanner stdout or stderr.
function scan(service, revision, run, retainReport) {
    const image = target(service, revision);
    const result = run('docker', [
        'run', '--rm', '-v', '/var/run/docker.sock:/var/run/docker.sock',
        '-v', 'capstone-trivy-cache:/root/.cache/trivy', scanner, 'image',
        '--image-src', 'docker', '--scanners', 'vuln', '--severity', severity,
        '--no-progress', '--format', 'json', '--exit-code', '1', '--timeout', '10m', image
    ], {shell: false, timeout: 660000, maxBuffer: 32 * 1024 * 1024});
    check(!result.error && !result.signal && result.status === 0, 'TRIVY_GATE_FAILED');
    const report = parse(result.stdout);
    check(report?.SchemaVersion === 2 && report.ArtifactType === 'container_image' &&
        report.ArtifactName === image, 'WRONG_SCAN_ARTIFACT');
    const id = report.Metadata?.ImageID;
    check(typeof id === 'string' && /^sha256:[a-f0-9]{64}$/.test(id), 'INVALID_SCAN_ID');
    check(Array.isArray(report.Results) && report.Results.length > 0 &&
        report.Results.every(r => r && typeof r.Target === 'string' && r.Target.length &&
            (r.Vulnerabilities === undefined ||
             (Array.isArray(r.Vulnerabilities) && r.Vulnerabilities.length === 0))),
        'UNVERIFIED_SCAN_RESULTS');
    const summary={image, imageId: id, reportDigest: digest(result.stdout)};
    if(retainReport!==undefined){
        check(typeof retainReport==='function','INVALID_SCAN_REPORT_SINK');
        retainReport(result.stdout,summary);
    }
    return summary;
}

// Pin the exact bytes passed to the archiver. This is not deployment authorization.
function indexManifest(summary) {
    check(typeof summary.sourceIndex === 'string' && summary.sourceIndex.length < 262144,
        'SCAN_INDEX_REQUIRED');
    const raw = Buffer.from(summary.sourceIndex, 'base64');
    check(raw.toString('base64') === summary.sourceIndex && digest(raw) === summary.imageId,
        'SCAN_INDEX_DIGEST_MISMATCH');
    const index = parse(raw);
    check(index.schemaVersion === 2 && index.mediaType === 'application/vnd.oci.image.index.v1+json' &&
        Array.isArray(index.manifests), 'INVALID_SCAN_INDEX');
    const platform = index.manifests.filter(m => m.platform?.os === 'linux' &&
        m.platform?.architecture === 'amd64');
    check(platform.length === 1 && /^sha256:[a-f0-9]{64}$/.test(platform[0].digest),
        'AMBIGUOUS_SCAN_PLATFORM');
    return platform[0].digest;
}

function bind(releaseBytes, manifests, summaries, context) {
    const release = parse(releaseBytes);
    check(release?.schemaVersion === 1 && jobPolicy.allowed(release.jobName) &&
        release.jobName === context.JOB_NAME && typeof release.buildNumber === 'string' &&
        /^[1-9][0-9]*$/.test(release.buildNumber) && release.buildNumber === context.BUILD_NUMBER &&
        release.buildUrl === context.BUILD_URL && typeof release.buildUrl === 'string' &&
        jobPolicy.validBuildUrl(release.buildUrl, release.jobName, release.buildNumber) &&
        Object.keys(release.images || {}).sort().join(',') === services.join(','),
        'RELEASE_CONTEXT_MISMATCH');
    const images = {};
    for (const service of services) {
        const revision = context[service.toUpperCase() + '_GIT_SHA'];
        const local = target(service, revision);
        const app = release.images[service];
        const summary = summaries[service];
        const bytes = manifests[service];
        const repo = 'ghcr.io/ninhdn93/capstone-' + service;
        check(app?.gitSha === revision &&
            app.tag === jobPolicy.imageTag(service, revision, release.jobName, release.buildNumber) &&
            app.platform === 'linux/amd64' && Buffer.isBuffer(bytes) &&
            app.digest === digest(bytes) && app.reference === repo + '@' + app.digest,
            'RELEASE_MANIFEST_MISMATCH');
        const manifest = parse(bytes);
        check(manifest?.schemaVersion === 2 &&
            manifest.mediaType === 'application/vnd.oci.image.manifest.v1+json' &&
            Array.isArray(manifest.layers) && manifest.layers.length > 0 &&
            manifest.config?.digest === app.configDigest, 'INVALID_OCI_MANIFEST');
        check(summary?.image === local && typeof summary.imageId === 'string' &&
            /^sha256:[a-f0-9]{64}$/.test(summary.imageId) &&
            typeof summary.reportDigest === 'string' && /^sha256:[a-f0-9]{64}$/.test(summary.reportDigest),
            'SCAN_CONFIG_MISMATCH');
        if (summary.sourceIndex !== undefined) {
            check(indexManifest(summary) === app.digest, 'SCAN_PLATFORM_MANIFEST_MISMATCH');
        } else {
            check(summary.imageId === app.configDigest, 'SCAN_CONFIG_MISMATCH');
        }
        images[service] = {reference: app.reference, configDigest: app.configDigest,
            scannedImage: local, reportDigest: summary.reportDigest};
        if (summary.sourceIndex !== undefined) Object.assign(images[service], {
            scanImageId: summary.imageId, sourceIndex: summary.sourceIndex
        });
    }
    return {schemaVersion: 1, jobName: release.jobName, buildNumber: release.buildNumber,
        releaseSha256: digest(releaseBytes).slice(7), scanner, severity, images,
        deploymentAuthorized: false};
}

function createRelease(env, io) {
    const manifests = {}, summaries = {}, images = {};
    for (const name of services) {
        const key = name.toUpperCase();
        manifests[name] = io.readFileSync(env.DOCKER_CONFIG + '/' + name + '.json');
        summaries[name] = parse(Buffer.from(env[key + '_SCAN_SUMMARY'] || ''));
        if (env.SCAN_INDEX_EVIDENCE === '1') {
            summaries[name].sourceIndex = io.readFileSync(env.DOCKER_CONFIG + '/' + name + '-index.json').toString('base64');
        }
        images[name] = {
            gitSha: env[key + '_GIT_SHA'],
            tag: env['GHCR_' + key + '_IMAGE'],
            digest: env[key + '_DIGEST'],
            reference: env[key + '_REFERENCE'],
            configDigest: parse(manifests[name])?.config?.digest,
            platform: 'linux/amd64'
        };
    }
    const releaseBytes = encode({
        schemaVersion: 1, buildNumber: env.BUILD_NUMBER, jobName: env.JOB_NAME,
        buildUrl: env.BUILD_URL, createdAt: new Date().toISOString(), images
    });
    const evidence = bind(releaseBytes, manifests, summaries, env);
    io.writeFileSync('release-images.json', releaseBytes);
    io.writeFileSync('scan-binding.json', encode(evidence));
}

// Rebuild the exact D25 wire format. This checks consistency, not who issued
// the report. Never infer scanner success from a self-reported digest alone.
function verifyBinding(releaseBytes, bindingBytes, manifests, context) {
    const proof = parse(bindingBytes);
    const summaries = {};
    for (const name of services) {
        const entry = proof?.images?.[name];
        summaries[name] = {
            image: entry?.scannedImage,
            imageId: entry?.scanImageId || entry?.configDigest,
            reportDigest: entry?.reportDigest
        };
        if (entry?.sourceIndex !== undefined) summaries[name].sourceIndex = entry.sourceIndex;
    }
    const expected = bind(releaseBytes, manifests, summaries, context);
    check(encode(expected).equals(bindingBytes), 'SCAN_BINDING_MISMATCH');
}

module.exports = {scan, bind, createRelease, verifyBinding, indexManifest};

if (require.main === module) {
    try {
        const service = process.argv[2];
        if (service === 'release') {
            createRelease(process.env, require('node:fs'));
        } else if (service === 'scan-id' || service === 'check-index') {
            const name = process.argv[3];
            const summary = parse(Buffer.from(process.env[name.toUpperCase() + '_SCAN_SUMMARY'] || ''));
            check(summary.image === target(name, process.env[name.toUpperCase() + '_GIT_SHA']) &&
                /^sha256:[a-f0-9]{64}$/.test(summary.imageId), 'INVALID_SCAN_ID');
            if (service === 'scan-id') process.stdout.write(summary.imageId);
            else {
                summary.sourceIndex = require('node:fs').readFileSync(
                    process.env.DOCKER_CONFIG + '/' + name + '-index.json').toString('base64');
                indexManifest(summary);
            }
        } else {
            const rev = process.env[service.toUpperCase() + '_GIT_SHA'];
            const summary = scan(service, rev, require('node:child_process').spawnSync,
                (raw,summary)=>require('./scan-evidence').recordScan(service,raw,summary,process.env));
            process.stdout.write(JSON.stringify(summary));
        }
    } catch (error) {
        console.error('Scan rejected:', /^[A-Z_]+$/.test(error.message) ? error.message : 'SCAN_ERROR');
        process.exitCode = 1;
    }
}
