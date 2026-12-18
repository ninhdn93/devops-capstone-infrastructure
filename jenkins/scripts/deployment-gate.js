'use strict';

/*
 * Capstone DEV deployment gate.
 *
 * Trusted authorization provisioning is external.
 * All deployment participants must share one protected state root.
 * No automatic stale-lock removal.
 * No Docker commands or deployment operations.
 */

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const jobPolicy = require('./job-policy');

const SHA256 = /^[a-f0-9]{64}$/;
const COMMIT = /^[a-f0-9]{40}$/;
const AUTH_ID = /^AUTH-DEV-DEPLOY-[A-Z0-9-]{1,64}$/;
const MAX_TTL = 15 * 60 * 1000;

function requireCondition(condition, code) {
    if (!condition) {
        throw new Error(code);
    }
}

function exactKeys(value, keys, code) {
    requireCondition(
        value !== null &&
        typeof value === 'object' &&
        !Array.isArray(value) &&
        Object.keys(value).sort().join('|') ===
        [...keys].sort().join('|'),
        code
    );
}

function parseTime(value) {
    requireCondition(
        typeof value === 'string' &&
        /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/
            .test(value),
        'INVALID_AUTH_TIMESTAMP'
    );

    const time = Date.parse(value);

    requireCondition(
        Number.isFinite(time) &&
        new Date(time).toISOString() === value,
        'INVALID_AUTH_TIMESTAMP'
    );

    return time;
}

function validateMode(publish, deploy) {
    requireCondition(
        typeof publish === 'boolean' &&
        typeof deploy === 'boolean',
        'INVALID_PIPELINE_MODE'
    );

    requireCondition(
        !deploy || publish,
        'DEPLOY_REQUIRES_PUBLISH'
    );

    if (deploy) return 'CI_PUBLISH_DEPLOY';
    if (publish) return 'CI_PUBLISH';

    return 'CI_ONLY';
}

function validateAuthorization(auth, expected, now) {

    exactKeys(auth, [
        'schemaVersion',
        'authorizationId',
        'decision',
        'environment',
        'jobName',
        'buildNumber',
        'infrastructureCommit',
        'releaseSha256',
        'issuedAt',
        'expiresAt'
    ], 'INVALID_AUTH_SCHEMA');

    exactKeys(expected, [
        'authorizationId',
        'jobName',
        'buildNumber',
        'infrastructureCommit',
        'releaseSha256'
    ], 'INVALID_EXPECTED_CONTEXT');

    requireCondition(
        auth.schemaVersion === 1,
        'UNSUPPORTED_AUTH_SCHEMA'
    );

    requireCondition(
        typeof auth.authorizationId === 'string' &&
        AUTH_ID.test(auth.authorizationId) &&
        auth.authorizationId === expected.authorizationId,
        'AUTH_ID_MISMATCH'
    );

    requireCondition(
        auth.decision === 'APPROVED',
        'AUTH_NOT_APPROVED'
    );

    requireCondition(
        auth.environment === 'DEV',
        'AUTH_ENVIRONMENT_MISMATCH'
    );

    requireCondition(
        jobPolicy.allowed(auth.jobName) &&
        auth.jobName === expected.jobName,
        'AUTH_JOB_MISMATCH'
    );

    requireCondition(
        typeof auth.buildNumber === 'string' &&
        /^[1-9][0-9]*$/.test(auth.buildNumber) &&
        auth.buildNumber === expected.buildNumber,
        'AUTH_BUILD_MISMATCH'
    );

    requireCondition(
        typeof auth.infrastructureCommit === 'string' &&
        COMMIT.test(auth.infrastructureCommit) &&
        auth.infrastructureCommit ===
            expected.infrastructureCommit,
        'AUTH_INFRASTRUCTURE_MISMATCH'
    );

    requireCondition(
        typeof auth.releaseSha256 === 'string' &&
        SHA256.test(auth.releaseSha256) &&
        auth.releaseSha256 === expected.releaseSha256,
        'AUTH_RELEASE_MISMATCH'
    );

    const issued = parseTime(auth.issuedAt);
    const expires = parseTime(auth.expiresAt);

    requireCondition(
        Number.isSafeInteger(now) &&
        now > 0 &&
        issued <= now &&
        now < expires &&
        expires > issued &&
        expires - issued <= MAX_TTL,
        'AUTH_TIME_WINDOW_INVALID'
    );

    return true;
}

/*
 * Store contract:
 * acquire(owner): atomic exclusive lock creation
 * consume(owner): atomic single-use marker creation
 * assertOwner(owner): verify current lock ownership
 * release(owner): remove only the owner's lock
 *
 * Failure after acquisition intentionally retains the lock.
 */

function beginDeployment(
    store, auth, expected, publish, deploy, clock
) {
    requireCondition(
        validateMode(publish, deploy) ===
            'CI_PUBLISH_DEPLOY',
        'DEPLOY_NOT_REQUESTED'
    );

    validateAuthorization(auth, expected, clock());

    const owner = Object.freeze({
        authorizationId: auth.authorizationId,
        jobName: auth.jobName,
        buildNumber: auth.buildNumber,
        infrastructureCommit: auth.infrastructureCommit,
        releaseSha256: auth.releaseSha256,
        lockToken: crypto.randomBytes(32).toString('hex')
    });

    store.acquire(owner);

    // Recheck expiration after lock acquisition.
    // Failure leaves the lock for manual review.
    validateAuthorization(auth, expected, clock());

    store.assertOwner(owner);
    store.consume(owner);
    store.assertOwner(owner);

    return owner;
}

function finishDeployment(
    store, owner, verificationComplete
) {
    requireCondition(
        verificationComplete === true,
        'DEPLOYMENT_VERIFICATION_INCOMPLETE'
    );

    store.assertOwner(owner);
    store.release(owner);

    return true;
}

function sameOwner(actual, expected) {
    return actual !== null &&
        typeof actual === 'object' &&
        Object.keys(actual).length ===
            Object.keys(expected).length &&
        Object.keys(expected).every(
            key => actual[key] === expected[key]
        );
}

/*
 * Production adapter.
 *
 * The root and consumed directory must be provisioned
 * independently on protected persistent storage.
 * Do not place these in a build workspace.
 *
 * All cooperating jobs must use the same root.
 */

function createFilesystemStore(root) {

    requireCondition(
        typeof root === 'string' &&
        path.isAbsolute(root),
        'INVALID_STATE_ROOT'
    );

    const absoluteRoot = path.resolve(root);
    const consumed = path.join(absoluteRoot, 'consumed');
    const lock = path.join(absoluteRoot, 'dev.lock');
    const ownerFile = path.join(lock, 'owner.json');

    function assertDirectory(directory) {
        const stat = fs.lstatSync(directory);

        requireCondition(
            stat.isDirectory() &&
            !stat.isSymbolicLink() &&
            fs.realpathSync(directory) === directory &&
            (stat.mode & 0o077) === 0 &&
            stat.uid === process.getuid(),
            'UNSAFE_STATE_DIRECTORY'
        );
    }

    function assertRoot() {
        assertDirectory(absoluteRoot);
        assertDirectory(consumed);
    }

    function writeExclusive(file, value) {
        const fd = fs.openSync(file, 'wx', 0o600);

        try {
            fs.writeFileSync(
                fd,
                JSON.stringify(value) + '\n',
                'utf8'
            );

            fs.fsyncSync(fd);
        } finally {
            fs.closeSync(fd);
        }
    }

    function syncDirectory(directory) {
        const fd = fs.openSync(directory, 'r');

        try {
            fs.fsyncSync(fd);
        } finally {
            fs.closeSync(fd);
        }
    }

    function assertOwner(owner) {
        assertRoot();
        assertDirectory(lock);

        const fd = fs.openSync(
            ownerFile,
            fs.constants.O_RDONLY |
            fs.constants.O_NOFOLLOW
        );

        let actual;

        try {
            const stat = fs.fstatSync(fd);

            requireCondition(
                stat.isFile() &&
                stat.uid === process.getuid() &&
                (stat.mode & 0o077) === 0 &&
                stat.size <= 8192,
                'UNSAFE_LOCK_OWNER_FILE'
            );

            actual = JSON.parse(
                fs.readFileSync(fd, 'utf8')
            );

        } finally {
            fs.closeSync(fd);
        }

        requireCondition(
            sameOwner(actual, owner),
            'LOCK_OWNER_MISMATCH'
        );
    }

    assertRoot();

    return {
        acquire(owner) {
            assertRoot();

            try {
                fs.mkdirSync(lock, { mode: 0o700 });
            } catch (error) {
                if (error.code === 'EEXIST') {
                    throw new Error('DEPLOYMENT_LOCK_HELD');
                }

                throw error;
            }

            syncDirectory(absoluteRoot);

            writeExclusive(ownerFile, owner);
            syncDirectory(lock);
        },

        assertOwner,

        consume(owner) {
            assertOwner(owner);

            requireCondition(
                AUTH_ID.test(owner.authorizationId),
                'INVALID_CONSUMPTION_ID'
            );

            const marker = path.join(
                consumed,
                owner.authorizationId + '.json'
            );

            try {
                writeExclusive(marker, {
                    ...owner,
                    consumedAt: new Date().toISOString()
                });
            } catch (error) {
                if (error.code === 'EEXIST') {
                    throw new Error('AUTH_ALREADY_CONSUMED');
                }

                throw error;
            }

            syncDirectory(consumed);
        },

        release(owner) {
            assertOwner(owner);

            // Non-recursive removal only.
            // Unexpected content blocks lock removal.

            requireCondition(
                fs.readdirSync(lock).join('|') ===
                    'owner.json',
                'UNEXPECTED_LOCK_CONTENT'
            );

            fs.unlinkSync(ownerFile);
            fs.rmdirSync(lock);
            syncDirectory(absoluteRoot);
        }
    };
}

/*
 * Memory adapter used only for synthetic tests.
 * No live files, locks or authorization records.
 */

function createMemoryStore() {

    let held = null;
    const consumed = new Set();

    function assertOwner(owner) {
        requireCondition(
            held !== null && sameOwner(held, owner),
            'LOCK_OWNER_MISMATCH'
        );
    }

    return {
        acquire(owner) {
            requireCondition(
                held === null,
                'DEPLOYMENT_LOCK_HELD'
            );

            held = { ...owner };
        },

        assertOwner,

        consume(owner) {
            assertOwner(owner);

            requireCondition(
                !consumed.has(owner.authorizationId),
                'AUTH_ALREADY_CONSUMED'
            );

            consumed.add(owner.authorizationId);
        },

        release(owner) {
            assertOwner(owner);
            held = null;
        },

        state() {
            return {
                locked: held !== null,
                consumed: consumed.size
            };
        }
    };
}

function selfTest() {

    const now = Date.now();
    const clock = () => now;

    const expected = {
        authorizationId: 'AUTH-DEV-DEPLOY-TEST-001',
        jobName: 'capstone-ci',
        buildNumber: '999',
        infrastructureCommit: 'a'.repeat(40),
        releaseSha256: 'b'.repeat(64)
    };

    const auth = {
        schemaVersion: 1,
        ...expected,
        decision: 'APPROVED',
        environment: 'DEV',
        issuedAt: new Date(now - 1000).toISOString(),
        expiresAt: new Date(now + 60000).toISOString()
    };

    let count = 0;

    function record(name) {
        count++;
        console.log('[PASS] ' + name);
    }

    function reject(name, code, action) {
        assert.throws(action, { message: code });
        record(name);
    }

    assert.equal(validateMode(false, false), 'CI_ONLY');
    record('CI-only mode');

    assert.equal(validateMode(true, false), 'CI_PUBLISH');
    record('Publish-only mode');

    assert.equal(
        validateMode(true, true),
        'CI_PUBLISH_DEPLOY'
    );
    record('Explicit deployment mode');

    reject(
        'Reject deployment without publish',
        'DEPLOY_REQUIRES_PUBLISH',
        () => validateMode(false, true)
    );

    reject(
        'Reject non-boolean parameter',
        'INVALID_PIPELINE_MODE',
        () => validateMode('false', false)
    );

    assert.equal(
        validateAuthorization(auth, expected, now),
        true
    );
    record('Valid authorization');

    const cases = [
        [
            'Reject wrong authorization ID',
            'AUTH_ID_MISMATCH',
            { authorizationId: 'AUTH-DEV-DEPLOY-OTHER' }
        ],
        [
            'Reject denied authorization',
            'AUTH_NOT_APPROVED',
            { decision: 'DENIED' }
        ],
        [
            'Reject PROD authorization',
            'AUTH_ENVIRONMENT_MISMATCH',
            { environment: 'PROD' }
        ],
        [
            'Reject wrong job',
            'AUTH_JOB_MISMATCH',
            { jobName: 'another-job' }
        ],
        [
            'Reject wrong build',
            'AUTH_BUILD_MISMATCH',
            { buildNumber: '998' }
        ],
        [
            'Reject infrastructure drift',
            'AUTH_INFRASTRUCTURE_MISMATCH',
            { infrastructureCommit: 'c'.repeat(40) }
        ],
        [
            'Reject release drift',
            'AUTH_RELEASE_MISMATCH',
            { releaseSha256: 'd'.repeat(64) }
        ],
        [
            'Reject expired authorization',
            'AUTH_TIME_WINDOW_INVALID',
            {
                issuedAt:
                    new Date(now - 60000).toISOString(),
                expiresAt:
                    new Date(now - 1).toISOString()
            }
        ],
        [
            'Reject future authorization',
            'AUTH_TIME_WINDOW_INVALID',
            { issuedAt:
                new Date(now + 1000).toISOString() }
        ],
        [
            'Reject excessive authorization TTL',
            'AUTH_TIME_WINDOW_INVALID',
            { expiresAt:
                new Date(now + MAX_TTL + 1).toISOString() }
        ],
        [
            'Reject unexpected authorization field',
            'INVALID_AUTH_SCHEMA',
            { password: 'synthetic-value' }
        ],
        [
            'Reject malformed timestamp',
            'INVALID_AUTH_TIMESTAMP',
            { expiresAt: 'invalid' }
        ]
    ];

    for (const [name, code, change] of cases) {
        reject(
            name,
            code,
            () => validateAuthorization(
                { ...auth, ...change }, expected, now
            )
        );
    }

    const store = createMemoryStore();

    reject(
        'Reject unrequested deployment',
        'DEPLOY_NOT_REQUESTED',
        () => beginDeployment(
            store, auth, expected, false, false, clock
        )
    );

    assert.deepEqual(
        store.state(),
        { locked: false, consumed: 0 }
    );

    const owner = beginDeployment(
        store, auth, expected, true, true, clock
    );

    assert.deepEqual(
        store.state(),
        { locked: true, consumed: 1 }
    );

    record('Acquire lock and consume authorization');

    reject(
        'Reject concurrent deployment',
        'DEPLOYMENT_LOCK_HELD',
        () => beginDeployment(
            store, auth, expected, true, true, clock
        )
    );

    reject(
        'Reject incorrect lock owner',
        'LOCK_OWNER_MISMATCH',
        () => finishDeployment(
            store,
            { ...owner, lockToken: 'f'.repeat(64) },
            true
        )
    );

    reject(
        'Retain lock on incomplete verification',
        'DEPLOYMENT_VERIFICATION_INCOMPLETE',
        () => finishDeployment(store, owner, false)
    );

    assert.equal(store.state().locked, true);

    assert.equal(
        finishDeployment(store, owner, true),
        true
    );

    assert.deepEqual(
        store.state(),
        { locked: false, consumed: 1 }
    );

    record('Release verified owner lock');

    reject(
        'Reject authorization replay',
        'AUTH_ALREADY_CONSUMED',
        () => beginDeployment(
            store, auth, expected, true, true, clock
        )
    );

    assert.deepEqual(
        store.state(),
        { locked: true, consumed: 1 }
    );

    record('Retain lock after consumption failure');

    const expirationStore = createMemoryStore();
    let calls = 0;

    reject(
        'Reject authorization expiring after acquisition',
        'AUTH_TIME_WINDOW_INVALID',
        () => beginDeployment(
            expirationStore,
            auth,
            expected,
            true,
            true,
            () => ++calls === 1 ? now : now + 60000
        )
    );

    assert.deepEqual(
        expirationStore.state(),
        { locked: true, consumed: 0 }
    );

    assert.equal(count, 27);

    console.log('SELF_TESTS=' + count + '/27');
}

module.exports = {
    validateMode,
    validateAuthorization,
    beginDeployment,
    finishDeployment,
    createFilesystemStore,
    createMemoryStore,
    selfTest
};

if (require.main === module) {
    try {
        requireCondition(
            process.argv.length === 3 &&
            process.argv[2] === '--self-test',
            'UNSUPPORTED_EXECUTION_MODE'
        );

        selfTest();
    } catch (error) {
        console.error('DEPLOYMENT_GATE_TEST_FAILED');
        process.exitCode = 1;
    }
}
