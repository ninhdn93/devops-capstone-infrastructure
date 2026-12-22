'use strict';

// PROD metadata/binding review only. No approval issuance, lock changes or apply.
const {createHash} = require('node:crypto');
const jobs = require('./job-policy');
const {validateApplication} = require('./validate-release');
const {verifyBinding} = require('./scan-binding');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const TTL = 15 * 60 * 1000;
const infrastructure = Object.freeze({
    nginx: 'sha256:90fafd82c0ef382e9210d10e993e6b2e855483bc73b57d8f51bd636182af9727',
    postgres: 'sha256:52b00bfc955d6dfd36c8ff101bbd80b45d472d690563971a218f2e279dcd0a1e'
});
const pending = Object.freeze([
    'AUTHENTICATED_REGISTRY_CONTENT', 'TRUSTED_RAW_SCAN_REVIEW',
    'INFRASTRUCTURE_SCAN_BINDING', 'LIVE_CLUSTER_DATABASE_BINDING',
    'CURRENT_RESTORE_VERIFIED_BACKUP', 'STAGING_ACCEPTANCE',
    'TRUSTED_PROD_APPROVAL', 'PERSISTENT_PROD_LOCK', 'REVIEWED_PROD_APPLY_ADAPTER'
]);
function check(value, code) { if (!value) throw new Error(code); }
function keys(value, expected, code) {
    check(value && typeof value === 'object' && !Array.isArray(value) &&
        Object.keys(value).sort().join('|') === [...expected].sort().join('|'), code);
}
function parse(bytes, code) {
    check(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= 1048576, code);
    try { return JSON.parse(new TextDecoder('utf-8', {fatal:true}).decode(bytes)); }
    catch { throw new Error(code); }
}
function timestamp(value) {
    check(typeof value === 'string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(value), 'INVALID_RELEASE_TIMESTAMP');
    const n = Date.parse(value);
    check(Number.isFinite(n) && new Date(n).toISOString() === value, 'INVALID_RELEASE_TIMESTAMP');
    return n;
}
function reviewProductionRelease(releaseBytes, bindingBytes, manifests, expected, now) {
    // expected must come from independently reviewed job/build/artifact metadata.
    // Never derive expected hashes/source revisions from the artifacts being checked.
    keys(expected, ['jobName','buildNumber','buildUrl','buildStartedAt','backendSha',
        'frontendSha','releaseSha256','bindingSha256'], 'INVALID_EXPECTED_CONTEXT');
    check(jobs.validBuildUrl(expected.buildUrl, expected.jobName, expected.buildNumber), 'INVALID_EXPECTED_BUILD');
    check(Number.isSafeInteger(now) && Number.isSafeInteger(expected.buildStartedAt) &&
        expected.buildStartedAt > 0 && now >= expected.buildStartedAt, 'INVALID_EXPECTED_TIME');
    check(/^[a-f0-9]{64}$/.test(expected.releaseSha256) &&
        /^[a-f0-9]{64}$/.test(expected.bindingSha256), 'INVALID_EXPECTED_HASH');
    const release = parse(releaseBytes, 'INVALID_RELEASE_BYTES');
    parse(bindingBytes, 'INVALID_BINDING_BYTES');
    check(sha(releaseBytes) === expected.releaseSha256, 'RELEASE_BYTES_MISMATCH');
    check(sha(bindingBytes) === expected.bindingSha256, 'BINDING_BYTES_MISMATCH');
    keys(release, ['schemaVersion','buildNumber','jobName','buildUrl','createdAt','images'], 'INVALID_RELEASE_SCHEMA');
    check(release.schemaVersion === 1 && release.jobName === expected.jobName &&
        release.buildNumber === expected.buildNumber && release.buildUrl === expected.buildUrl, 'RELEASE_BUILD_MISMATCH');
    const created = timestamp(release.createdAt);
    check(created >= expected.buildStartedAt && created <= now && now - created <= TTL, 'RELEASE_TIMESTAMP_OUTSIDE_WINDOW');
    keys(release.images, ['backend','frontend'], 'APPLICATION_INVENTORY_MISMATCH');
    keys(manifests, ['backend','frontend'], 'MANIFEST_INVENTORY_MISMATCH');
    const images = {};
    for (const name of ['backend','frontend']) {
        images[name] = validateApplication(name, release.images[name], release.jobName, release.buildNumber);
        check(release.images[name].gitSha === expected[name + 'Sha'], 'CHECKOUT_REVISION_MISMATCH');
    }
    verifyBinding(releaseBytes, bindingBytes, manifests, {
        JOB_NAME: expected.jobName, BUILD_NUMBER: expected.buildNumber, BUILD_URL: expected.buildUrl,
        BACKEND_GIT_SHA: expected.backendSha, FRONTEND_GIT_SHA: expected.frontendSha
    });
    return Object.freeze({environment:'PROD',namespace:'capstone-prod',
        releaseSha256:expected.releaseSha256,bindingSha256:expected.bindingSha256,
        applications:Object.freeze(images),infrastructure,
        releaseMetadataVerified:true,scanBindingConsistencyVerified:true,
        deploymentAuthorized:false,deploymentEligibility:'BLOCKED',pendingRequirements:pending});
}
module.exports = Object.freeze({reviewProductionRelease,infrastructure});
