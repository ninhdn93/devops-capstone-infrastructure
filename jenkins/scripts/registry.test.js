'use strict';

// node jenkins/scripts/registry.test.js also runs the scan-binding regression suite.
const assert = require('node:assert/strict');
const {observation, passed} = require('./scan-binding.test');
const {fetchManifests} = require('./adapters/registry');
const {sha256Bytes} = require('./adapters/contracts');
const credentials = {username: 'fixture', pat: 'synthetic_pat'};
const media = 'application/vnd.oci.image.manifest.v1+json';

function fixture(change = () => {}, extraOutput, readApproval) {
    const requests = [];
    const f = observation(undefined, async (url, options) => {
        const index = requests.length;
        requests.push({url, options});
        const service = index < 2 ? 'backend' : 'frontend';
        const auth = index % 2 === 0;
        const digest = f.input.targetImages[service].split('@')[1];
        const response = {
            status: 200, body: auth ? '{"token":"temporary"}' : manifests[service],
            headers: auth ? {'content-type':'application/json; charset=utf-8'} :
                {'content-type':media, 'docker-content-digest':digest}
        };
        change(index, response, f);
        return new Response(response.body, response);
    }, extraOutput, readApproval);
    const {manifests, ...evidence} = f.evidence;
    return {...f, requests, artifacts: evidence, run: () =>
        f.observer.observeWithRegistry(f.input, evidence, credentials)};
}

async function suite() {
    let count = 0;
    const f = fixture();
    const result = await f.run();
    assert.equal(f.requests.length, 4);
    for (const [index, {url, options}] of f.requests.entries()) {
        const service = index < 2 ? 'backend' : 'frontend';
        const repo = 'ninhdn93/capstone-' + service;
        const expected = f.input.targetImages[service].split('@')[1];
        assert.equal(options.method, 'GET');
        assert.equal(options.redirect, 'error');
        assert.ok(options.signal);
        if (index % 2 === 0) {
            assert.equal(url, 'https://ghcr.io/token?service=ghcr.io&scope=' +
                encodeURIComponent('repository:' + repo + ':pull'));
            assert.ok(options.headers.Authorization.startsWith('Basic '));
        } else {
            assert.equal(url, 'https://ghcr.io/v2/' + repo + '/manifests/' + expected);
            assert.equal(options.headers.Authorization, 'Bearer temporary');
            assert.equal(options.headers.Accept, media);
        }
    }
    assert.equal(result.registryContentVerified, true);
    assert.equal(result.pendingEvidence.length, 5);
    assert.ok(!result.pendingEvidence.includes('REGISTRY_CONTENT_BINDING'));
    assert.equal(result.scanIdentityVerified, false);
    assert.equal(result.deploymentAuthorized, false);
    assert.equal(result.deploymentEligibility, 'BLOCKED');
    assert.doesNotMatch(JSON.stringify(result), /synthetic_pat|temporary|Authorization/);
    count++;

    for (const [name, at, change, code] of [
        ['Denied token', 0, r => r.status = 403, 'REGISTRY_ACCESS_DENIED'],
        ['Missing token', 0, r => r.body = '{}', 'INVALID_REGISTRY_TOKEN'],
        ['Malformed token JSON', 0, r => r.body = 'bad', 'INVALID_REGISTRY_JSON'],
        ['Manifest redirect', 1, r => r.status = 302, 'REGISTRY_HTTP_ERROR'],
        ['Unexpected media type', 1, r => r.headers['content-type'] = 'text/html', 'REGISTRY_MEDIA_TYPE_MISMATCH'],
        ['Digest header drift', 1, r => r.headers['docker-content-digest'] = 'wrong', 'REGISTRY_DIGEST_HEADER_MISMATCH'],
        ['Oversized response', 1, r => r.headers['content-length'] = '4194305', 'REGISTRY_RESPONSE_LIMIT'],
        ['Oversized stream', 0, r => r.body = 'x'.repeat(65537), 'REGISTRY_RESPONSE_LIMIT'],
        ['Frontend denied', 3, r => r.status = 401, 'REGISTRY_ACCESS_DENIED'],
        ['Frontend drift', 3, r => r.body = Buffer.concat([r.body, Buffer.from(' ')]), 'REGISTRY_MANIFEST_DRIFT'],
        ['Redact transport failures', 1, () => { throw new Error('synthetic_pat'); }, 'REGISTRY_REQUEST_FAILED']
    ]) {
        const x = fixture((i, r) => { if (i === at) change(r); });
        await assert.rejects(x.run, {message: code}, name);
        assert.equal(x.requests.length, at + 1);
        assert.equal(x.calls.length, 0);
        count++;
    }
    const injected = fixture();
    injected.artifacts.manifests = injected.evidence.manifests;
    await assert.rejects(injected.run, /INVALID_RELEASE_EVIDENCE/);
    assert.equal(injected.requests.length, 0);
    count++;

    const drift = fixture();
    drift.artifacts.bindingBytes[0] ^= 1;
    await assert.rejects(drift.run, /BINDING_BYTES_MISMATCH/);
    assert.equal(drift.requests.length, 0);
    count++;

    const snapshot = fixture((index, response, state) => {
        if (index === 0) state.evidence.releaseBytes.fill(0);
    });
    assert.equal((await snapshot.run()).registryContentVerified, true);
    count++;
    const malformed = fixture();
    const invalid = Buffer.from(JSON.stringify({
        schemaVersion: 2, mediaType: media,
        config: {digest: 'sha256:' + '0'.repeat(64)}, layers: [{}]
    }));
    const targets = {...malformed.input.targetImages,
        backend: 'ghcr.io/ninhdn93/capstone-backend@sha256:' + sha256Bytes(invalid)};
    await assert.rejects(fetchManifests(targets, credentials, async url =>
        url.includes('/token?') ? Response.json({token: 'temporary'}) :
            new Response(invalid, {headers: {'content-type': media}})),
        /INVALID_REGISTRY_MANIFEST/);
    count++;

    const now = Date.now;
    const expiring = fixture(index => {
        if (index === 3) Date.now = () => now() + 16 * 60 * 1000;
    });
    try {
        await assert.rejects(expiring.run, /RELEASE_TIMESTAMP_OUTSIDE_WINDOW/);
        assert.equal(expiring.requests.length, 4);
        assert.equal(expiring.calls.length, 0);
        count++;
    } finally {
        Date.now = now;
    }
    return {registryTests: count, regressionTests: passed, total: count + passed};
}

module.exports = suite;
module.exports.fixture = fixture;
if (require.main === module) {
    suite().then(console.log).catch(error => {
        console.error(error);
        process.exitCode = 1;
    });
}
