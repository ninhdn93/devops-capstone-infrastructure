'use strict';

// Read-only evidence for a lock already acquired by the deployment gate.
// No approval issuer, lock acquisition, consumption or release in this adapter.
const fs = require('node:fs');
const {isDeepStrictEqual} = require('node:util');
const {STATE_ROOT, validateContext, isSha256} = require('./contracts');
const {validateAuthorization} = require('../deployment-gate');
const APPROVALS = '/run/capstone/approvals';

function check(ok, code) {
    if (!ok) throw new Error(code);
}

function readProtected(path, directory, uid) {
    const flags = fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW |
        fs.constants.O_NONBLOCK | (directory ? fs.constants.O_DIRECTORY : 0);
    const fd = fs.openSync(path, flags);
    try {
        const stat = fs.fstatSync(fd);
        check(fs.realpathSync(path) === path && stat.uid === uid &&
            (stat.mode & (uid === 0 ? 0o022 : 0o077)) === 0, 'UNSAFE_EVIDENCE_PATH');
        if (directory) {
            check(stat.isDirectory(), 'INVALID_STATE_DIRECTORY');
            return;
        }
        check(stat.isFile() && stat.nlink === 1 && stat.size > 0 && stat.size <= 16384,
            'INVALID_EVIDENCE_FILE');
        const bytes = Buffer.alloc(stat.size + 1);
        check(fs.readSync(fd, bytes, 0, bytes.length, 0) === stat.size, 'EVIDENCE_CHANGED');
        return JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(bytes.subarray(0, stat.size)));
    } finally {
        fs.closeSync(fd);
    }
}

function readMountedEvidence(id) {
    check(/^AUTH-DEV-DEPLOY-[A-Z0-9-]{1,64}$/.test(id), 'INVALID_APPROVAL_ID');
    try {
        check(process.platform === 'linux' && process.getuid() === 1000, 'INVALID_AGENT');
        const mounts = fs.readFileSync('/proc/self/mountinfo', 'utf8').split('\n')
            .map(line => line.split(' '));
        for (const [path, mode] of [[APPROVALS, 'ro'], [STATE_ROOT, 'rw']]) {
            const records = mounts.filter(fields => fields[4] === path);
            check(records.length === 1 && records[0][5].split(',').includes(mode) &&
                !mounts.some(fields => fields[4]?.startsWith(path + '/')), 'INVALID_MOUNT');
            const type = records[0][records[0].indexOf('-') + 1];
            if (mode === 'rw') check(!['tmpfs','ramfs','overlay'].includes(type), 'VOLATILE_STATE');
        }
        const lock = STATE_ROOT + '/dev.lock';
        const used = STATE_ROOT + '/consumed';
        readProtected(APPROVALS, true, 0);
        for (const dir of [STATE_ROOT, used, lock]) readProtected(dir, true, 1000);
        return {
            approval: readProtected(APPROVALS + '/' + id + '.json', false, 0),
            owner: readProtected(lock + '/owner.json', false, 1000),
            marker: readProtected(used + '/' + id + '.json', false, 1000)
        };
    } catch {
        throw new Error('PROTECTED_EVIDENCE_UNAVAILABLE');
    }
}

function verifyApproval(context, evidence, owner, read = readMountedEvidence) {
    const ctx = validateContext(context);
    const expected = {...ctx, jobName: owner?.jobName, infrastructureCommit: owner?.infrastructureCommit};
    check(typeof owner?.lockToken === 'string' && isSha256(owner.lockToken) &&
        isDeepStrictEqual(owner, {...expected, lockToken: owner.lockToken}), 'INVALID_LOCK_CONTEXT');
    const {approval, owner: stored, marker} = read(ctx.authorizationId);
    const now = Date.now();
    validateAuthorization(approval.authorization, expected, now);
    check(isDeepStrictEqual(stored, owner), 'LOCK_OWNER_MISMATCH');
    const consumed = Date.parse(marker?.consumedAt);
    check(Number.isFinite(consumed) && new Date(consumed).toISOString() === marker.consumedAt &&
        consumed >= Date.parse(approval.authorization.issuedAt) && consumed <= now &&
        isDeepStrictEqual(marker, {...owner, consumedAt: marker.consumedAt}), 'LOCK_RECEIPT_MISMATCH');
    check(isSha256(evidence.bindingSha256) && approval.bindingSha256 === evidence.bindingSha256 &&
        isDeepStrictEqual(approval.build, evidence.build), 'APPROVAL_ARTIFACT_MISMATCH');
    // A reviewer must explicitly attest to the exact D25 summary. A checksum
    // supplied by the workspace alone never grants scan identity credit.
    check(approval.scanReview === 'VERIFIED', 'SCAN_REVIEW_REQUIRED');
    return approval;
}

module.exports = Object.freeze({verifyApproval, readMountedEvidence});
