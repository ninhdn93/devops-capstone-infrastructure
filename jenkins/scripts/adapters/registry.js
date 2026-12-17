'use strict';

// GHCR only. Callers supply credentials in memory, never via the release JSON.
// The injected transport is a trusted dependency used for offline tests.
const contracts = require('./contracts');
const media = 'application/vnd.oci.image.manifest.v1+json';

function check(ok, code) {
    if (!ok) throw new Error(code);
}

async function get(request, url, authorization, accept, limit, digest) {
    const signal = AbortSignal.timeout(15000);
    let response;
    try {
        response = await request(url, {
            method: 'GET', redirect: 'error', signal,
            headers: {Authorization: authorization, Accept: accept}
        });
    } catch {
        throw new Error('REGISTRY_REQUEST_FAILED');
    }
    try {
        check(response.status !== 401 && response.status !== 403, 'REGISTRY_ACCESS_DENIED');
        check(response.status === 200 && !response.redirected, 'REGISTRY_HTTP_ERROR');
        const type = response.headers.get('content-type')?.split(';')[0].trim().toLowerCase();
        check(type === accept, 'REGISTRY_MEDIA_TYPE_MISMATCH');
        if (digest) {
            const header = response.headers.get('docker-content-digest');
            check(!header || header === digest, 'REGISTRY_DIGEST_HEADER_MISMATCH');
        }
        check(Number(response.headers.get('content-length')) <= limit, 'REGISTRY_RESPONSE_LIMIT');
        const chunks = [];
        let size = 0;
        try {
            for await (const chunk of response.body) {
                size += chunk.length;
                if (size > limit) break;
                chunks.push(chunk);
            }
        } catch {
            throw new Error('REGISTRY_READ_FAILED');
        }
        check(size <= limit, 'REGISTRY_RESPONSE_LIMIT');
        return Buffer.concat(chunks);
    } finally {
        if (response.body && !response.bodyUsed) await response.body.cancel().catch(() => {});
    }
}

function decode(bytes) {
    try {
        return JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(bytes));
    } catch {
        throw new Error('INVALID_REGISTRY_JSON');
    }
}

async function fetchManifests(images, credentials, request = globalThis.fetch) {
    const targets = contracts.validateImageSet(images);
    const {username, pat} = credentials || {};
    check(typeof username === 'string' && /^[A-Za-z0-9-]{1,39}$/.test(username) &&
        typeof pat === 'string' && /^[A-Za-z0-9_]+$/.test(pat), 'REGISTRY_CREDENTIALS_REQUIRED');
    const basic = 'Basic ' + Buffer.from(username + ':' + pat).toString('base64');
    const manifests = {};
    for (const service of contracts.APPLICATIONS) {
        const repo = 'ninhdn93/capstone-' + service;
        const digest = targets[service].split('@')[1];
        const scope = encodeURIComponent('repository:' + repo + ':pull');
        const auth = await get(request, 'https://ghcr.io/token?service=ghcr.io&scope=' + scope,
            basic, 'application/json', 65536);
        const token = decode(auth)?.token;
        check(typeof token === 'string' && /^[A-Za-z0-9._~+/-]+=*$/.test(token),
            'INVALID_REGISTRY_TOKEN');
        const raw = await get(request, 'https://ghcr.io/v2/' + repo + '/manifests/' + digest,
            'Bearer ' + token, media, 4194304, digest);
        check('sha256:' + contracts.sha256Bytes(raw) === digest, 'REGISTRY_MANIFEST_DRIFT');
        const manifest = decode(raw);
        check(manifest?.schemaVersion === 2 && manifest.mediaType === media &&
            contracts.isDigest(manifest.config?.digest) &&
            Array.isArray(manifest.layers) && manifest.layers.length > 0 &&
            manifest.layers.every(layer => contracts.isDigest(layer?.digest)),
            'INVALID_REGISTRY_MANIFEST');
        manifests[service] = raw;
    }
    return manifests;
}

module.exports = Object.freeze({fetchManifests});
