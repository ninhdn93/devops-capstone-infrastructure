'use strict';

// Offline suite: no Docker, network, Jenkins or filesystem lock operations.
const assert = require('node:assert/strict');
const registry = require('./registry.test');
const protectedTests = require('./protected.test');
const gate = require('./deployment-gate');

function locked(change = () => {}) {
    let reads = 0;
    const f = registry.fixture(undefined, protectedTests.metadata, () => {
        const state = JSON.parse(JSON.stringify({approval, owner, marker}));
        change(state, ++reads);
        return state;
    });
    const now = Date.now();
    const expected = {...f.input.context, jobName: 'capstone-ci', infrastructureCommit: 'd'.repeat(40)};
    const authorization = {...expected, decision: 'APPROVED', environment: 'DEV', schemaVersion: 1,
        issuedAt: new Date(now - 1000).toISOString(), expiresAt: new Date(now + 60000).toISOString()};
    const approval = {authorization, database: protectedTests.database, build: f.artifacts.build,
        scanReview: 'VERIFIED', bindingSha256: f.artifacts.bindingSha256};
    const owner = gate.beginDeployment(gate.createMemoryStore(), authorization, expected,
        true, true, () => now);
    const marker = {...owner, consumedAt: new Date(now).toISOString()};
    return {...f, owner, reads: () => reads, verifyLocked: () =>
        f.observer.observeLocked(f.input, f.artifacts, {username:'fixture', pat:'fixture'}, owner)};
}

async function suite() {
    const prior = await registry();
    const protectedCount = await protectedTests.suite();
    let count = 0;
    const f = locked();
    const result = await f.verifyLocked();
    assert.equal(f.reads(), 3);
    assert.deepEqual(result.pendingEvidence, []);
    assert.equal(result.lockOwnershipVerified, true);
    assert.equal(result.authorizationSourceVerified, true);
    assert.equal(result.scanIdentitySource, 'REVIEWED_BINDING');
    assert.equal(result.deploymentEligibility, 'BLOCKED');
    assert.equal(result.deploymentAuthorized, false);
    assert.equal(result.automaticRollback, false);
    assert.ok(!JSON.stringify(result).includes(f.owner.lockToken));
    count++;

    for (const [name, change, code] of [
        ['Unknown source', () => { throw new Error('PROTECTED_EVIDENCE_UNAVAILABLE'); }, /UNAVAILABLE/],
        ['Wrong build', s => s.approval.authorization.buildNumber = '19', /AUTH_BUILD/],
        ['Wrong commit', s => s.approval.authorization.infrastructureCommit = 'a'.repeat(40), /AUTH_INFRASTRUCTURE/],
        ['Wrong release', s => s.approval.authorization.releaseSha256 = 'b'.repeat(64), /AUTH_RELEASE/],
        ['Expired', s => s.approval.authorization.expiresAt = new Date(0).toISOString(), /AUTH_TIME/],
        ['Unreviewed scan', s => delete s.approval.scanReview, /SCAN_REVIEW_REQUIRED/],
        ['Wrong scan', s => s.approval.bindingSha256 = '0'.repeat(64), /ARTIFACT_MISMATCH/],
        ['Wrong checkout', s => s.approval.build.backendSha = 'c'.repeat(40), /ARTIFACT_MISMATCH/],
        ['Missing owner', s => delete s.owner, /LOCK_OWNER/],
        ['Missing receipt', s => delete s.marker, /LOCK_RECEIPT/],
        ['Different receipt', s => s.marker.lockToken = '0'.repeat(64), /LOCK_RECEIPT/],
        ['Old receipt', s => s.marker.consumedAt = new Date(0).toISOString(), /LOCK_RECEIPT/],
        ['Invalid baseline', s => s.approval.database.clusterId = '0', /INVALID_CLUSTER/]
    ]) {
        const invalid = locked(change);
        await assert.rejects(invalid.verifyLocked, code, name);
        assert.equal(invalid.requests.length, 0);
        assert.equal(invalid.calls.length, 0);
        count++;
    }
    for (const round of [2, 3]) {
        const lost = locked((s, n) => { if (n === round) s.owner.lockToken = 'e'.repeat(64); });
        await assert.rejects(lost.verifyLocked, /LOCK_OWNER_MISMATCH/);
        assert.equal(lost.reads(), round);
        count++;
    }
    const drift = locked((s, n) => { if (n > 1) s.approval.database.clusterId = '123'; });
    await assert.rejects(drift.verifyLocked, /APPROVAL_DRIFT/);
    count++;
    return {...prior, protectedTests: protectedCount, approvalTests: count,
        total: prior.total + protectedCount + count};
}
module.exports = suite;
if (require.main === module) suite().then(console.log)
    .catch(error => { console.error(error); process.exitCode = 1; });
