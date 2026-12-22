'use strict';

/*
 * Capstone DEV release metadata validator.
 * No external dependencies.
 * No Docker or deployment operations.
 */

const assert = require('node:assert/strict');
const jobPolicy = require('./job-policy');

const NAMESPACE = 'ghcr.io/ninhdn93/capstone-';
const PLATFORM = 'linux/amd64';
const DIGEST = /^sha256:[a-f0-9]{64}$/;
const COMMIT = /^[a-f0-9]{40}$/;

const INFRASTRUCTURE = Object.freeze({
    nginx:
        NAMESPACE + 'nginx@sha256:' +
        '1bd9f4930727a907a603e5f112d3871c7dbc3be1d79c0271a6ed24c7adfb313d',
    postgres:
        NAMESPACE + 'postgres@sha256:' +
        'df1dded8abe2d101a7550fcf40ba0f042fcf9cdbbdc771ae006d59c6678a8857'
});

function requireCondition(condition, code) {
    if (!condition) {
        throw new Error(code);
    }
}

function exactKeys(value, expected, code) {
    requireCondition(
        value !== null &&
        typeof value === 'object' &&
        !Array.isArray(value),
        code
    );

    requireCondition(
        Object.keys(value).sort().join('|') ===
        [...expected].sort().join('|'),
        code
    );
}

function validateApplication(name, image, job, build) {
    exactKeys(image, [
        'gitSha',
        'tag',
        'digest',
        'reference',
        'configDigest',
        'platform'
    ], 'INVALID_APPLICATION_SCHEMA');

    requireCondition(
        typeof image.gitSha === 'string' &&
        COMMIT.test(image.gitSha),
        'INVALID_GIT_SHA'
    );

    requireCondition(
        typeof image.digest === 'string' &&
        DIGEST.test(image.digest),
        'INVALID_MANIFEST_DIGEST'
    );

    requireCondition(
        typeof image.configDigest === 'string' &&
        DIGEST.test(image.configDigest),
        'INVALID_CONFIG_DIGEST'
    );

    const repository = NAMESPACE + name;

    requireCondition(
        image.tag === jobPolicy.imageTag(name, image.gitSha, job, build),
        'INVALID_IMAGE_TAG'
    );

    requireCondition(
        image.reference === repository + '@' + image.digest,
        'INVALID_IMAGE_REFERENCE'
    );

    requireCondition(
        image.platform === PLATFORM,
        'INVALID_PLATFORM'
    );

    return image.reference;
}

function parseReleaseEnv(text) {
    requireCondition(
        typeof text === 'string',
        'INVALID_ENV_INPUT'
    );

    const values = Object.create(null);

    const allowed = [
        'BACKEND_IMAGE',
        'FRONTEND_IMAGE',
        'NGINX_IMAGE',
        'POSTGRES_IMAGE'
    ];

    for (const line of text.split(/\r?\n/)) {
        const value = line.trim();

        if (!value || value.startsWith('#')) {
            continue;
        }

        const match = /^([A-Z_]+)=(\S+)$/.exec(value);

        requireCondition(
            match !== null &&
            allowed.includes(match[1]) &&
            !Object.prototype.hasOwnProperty.call(
                values, match[1]
            ),
            'INVALID_RELEASE_ENV'
        );

        values[match[1]] = match[2];
    }

    exactKeys(
        values,
        allowed,
        'RELEASE_ENV_FIELDS_MISMATCH'
    );

    for (const key of allowed) {
        const service = key.replace('_IMAGE', '').toLowerCase();
        const parts = values[key].split('@');

        requireCondition(
            parts.length === 2 &&
            parts[0] === NAMESPACE + service &&
            DIGEST.test(parts[1]),
            'INVALID_BASELINE_REFERENCE'
        );
    }

    requireCondition(
        values.NGINX_IMAGE === INFRASTRUCTURE.nginx &&
        values.POSTGRES_IMAGE === INFRASTRUCTURE.postgres,
        'INFRASTRUCTURE_BASELINE_DRIFT'
    );

    return values;
}

function validateRelease(release, envText, expected) {

    exactKeys(expected, [
        'jobName',
        'buildNumber',
        'buildUrl',
        'buildStartedAt',
        'now',
        'backendSha',
        'frontendSha'
    ], 'INVALID_EXPECTED_CONTEXT');

    requireCondition(
        Number.isSafeInteger(expected.buildStartedAt) &&
        Number.isSafeInteger(expected.now) &&
        expected.buildStartedAt > 0 &&
        expected.now >= expected.buildStartedAt,
        'INVALID_EXPECTED_TIME_WINDOW'
    );

    exactKeys(release, [
        'schemaVersion',
        'buildNumber',
        'jobName',
        'buildUrl',
        'createdAt',
        'images'
    ], 'INVALID_RELEASE_SCHEMA');

    requireCondition(
        release.schemaVersion === 1,
        'UNSUPPORTED_RELEASE_SCHEMA'
    );

    requireCondition(
        jobPolicy.allowed(release.jobName) &&
        release.jobName === expected.jobName,
        'RELEASE_JOB_MISMATCH'
    );

    requireCondition(
        typeof release.buildNumber === 'string' &&
        /^[1-9][0-9]*$/.test(release.buildNumber) &&
        release.buildNumber === expected.buildNumber,
        'RELEASE_BUILD_MISMATCH'
    );

    requireCondition(
        typeof release.buildUrl === 'string' &&
        release.buildUrl === expected.buildUrl,
        'RELEASE_BUILD_URL_MISMATCH'
    );

    const url = new URL(release.buildUrl);

    requireCondition(
        ['http:', 'https:'].includes(url.protocol) &&
        !url.username &&
        !url.password &&
        !url.search &&
        !url.hash &&
        jobPolicy.validBuildUrl(release.buildUrl, release.jobName, release.buildNumber),
        'INVALID_BUILD_URL'
    );

    requireCondition(
        typeof release.createdAt === 'string' &&
        /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/
            .test(release.createdAt),
        'INVALID_RELEASE_TIMESTAMP'
    );

    const created = Date.parse(release.createdAt);

    requireCondition(
        Number.isFinite(created) &&
        new Date(created).toISOString() === release.createdAt &&
        created >= expected.buildStartedAt &&
        created <= expected.now &&
        expected.now - created <= 15 * 60 * 1000,
        'RELEASE_TIMESTAMP_OUTSIDE_WINDOW'
    );

    exactKeys(
        release.images,
        ['backend', 'frontend'],
        'APPLICATION_INVENTORY_MISMATCH'
    );

    const backend = validateApplication(
        'backend', release.images.backend, release.jobName, release.buildNumber
    );

    const frontend = validateApplication(
        'frontend', release.images.frontend, release.jobName, release.buildNumber
    );

    requireCondition(
        release.images.backend.gitSha === expected.backendSha &&
        release.images.frontend.gitSha === expected.frontendSha,
        'CHECKOUT_REVISION_MISMATCH'
    );

    const baseline = parseReleaseEnv(envText);

    return {
        schemaVersion: 1,
        jobName: release.jobName,
        buildNumber: release.buildNumber,
        createdAt: release.createdAt,
        images: {
            backend,
            frontend,
            nginx: baseline.NGINX_IMAGE,
            postgres: baseline.POSTGRES_IMAGE
        },
        validation: {
            metadataValidated: true,
            registryContentVerified: false,
            scanIdentityVerified: false,
            deploymentAuthorized: false
        }
    };
}

function selfTest() {

    const now = Date.now();
    const revision = 'a'.repeat(40);
    const digest = 'sha256:' + 'b'.repeat(64);
    const configDigest = 'sha256:' + 'c'.repeat(64);

    const expected = {
        jobName: 'capstone-ci',
        buildNumber: '999',
        buildUrl: 'http://jenkins/job/capstone-ci/999/',
        buildStartedAt: now - 60000,
        now,
        backendSha: revision,
        frontendSha: revision
    };

    function application(name) {
        return {
            gitSha: revision,
            tag: NAMESPACE + name + ':' + revision,
            digest,
            reference: NAMESPACE + name + '@' + digest,
            configDigest,
            platform: PLATFORM
        };
    }

    const release = {
        schemaVersion: 1,
        buildNumber: expected.buildNumber,
        jobName: expected.jobName,
        buildUrl: expected.buildUrl,
        createdAt: new Date(now - 1000).toISOString(),
        images: {
            backend: application('backend'),
            frontend: application('frontend')
        }
    };

    const envText = [
        'BACKEND_IMAGE=' + release.images.backend.reference,
        'FRONTEND_IMAGE=' + release.images.frontend.reference,
        'NGINX_IMAGE=' + INFRASTRUCTURE.nginx,
        'POSTGRES_IMAGE=' + INFRASTRUCTURE.postgres
    ].join('\n');

    const clone = value =>
        JSON.parse(JSON.stringify(value));

    let passed = 0;

    function record(name) {
        passed++;
        console.log('[PASS] ' + name);
    }

    const validated = validateRelease(
        release, envText, expected
    );

    assert.equal(Object.keys(validated.images).length, 4);
    assert.equal(validated.images.backend, release.images.backend.reference);
    assert.equal(validated.images.frontend, release.images.frontend.reference);
    assert.equal(validated.images.nginx, INFRASTRUCTURE.nginx);
    assert.equal(validated.images.postgres, INFRASTRUCTURE.postgres);
    assert.equal(validated.validation.deploymentAuthorized, false);
    assert.equal(validated.validation.registryContentVerified, false);

    record('Valid four-image metadata');

    const cases = [
        ['Mutable tag', 'INVALID_IMAGE_REFERENCE', r => {
            r.images.backend.reference =
                NAMESPACE + 'backend:latest';
        }],
        ['Wrong repository', 'INVALID_IMAGE_REFERENCE', r => {
            r.images.backend.reference =
                NAMESPACE + 'frontend@' + digest;
        }],
        ['Invalid digest', 'INVALID_MANIFEST_DIGEST', r => {
            r.images.backend.digest = 'sha256:invalid';
        }],
        ['Wrong platform', 'INVALID_PLATFORM', r => {
            r.images.frontend.platform = 'linux/arm64';
        }],
        ['Wrong build number', 'RELEASE_BUILD_MISMATCH', r => {
            r.buildNumber = '998';
        }],
        ['Stale timestamp', 'RELEASE_TIMESTAMP_OUTSIDE_WINDOW', r => {
            r.createdAt =
                new Date(now - 3600000).toISOString();
        }],
        ['Future timestamp', 'RELEASE_TIMESTAMP_OUTSIDE_WINDOW', r => {
            r.createdAt =
                new Date(now + 60000).toISOString();
        }],
        ['Wrong checkout revision', 'CHECKOUT_REVISION_MISMATCH', r => {
            r.images.backend.gitSha = 'd'.repeat(40);
            r.images.backend.tag =
                NAMESPACE + 'backend:' + 'd'.repeat(40);
        }],
        ['Unexpected image', 'APPLICATION_INVENTORY_MISMATCH', r => {
            r.images.nginx = application('nginx');
        }],
        ['Missing image', 'APPLICATION_INVENTORY_MISMATCH', r => {
            delete r.images.frontend;
        }],
        ['Wrong schema', 'UNSUPPORTED_RELEASE_SCHEMA', r => {
            r.schemaVersion = 2;
        }],
        ['Unknown credential field', 'INVALID_RELEASE_SCHEMA', r => {
            r.password = 'synthetic-test-value';
        }]
    ];

    for (const [name, code, mutate] of cases) {
        const invalid = clone(release);

        mutate(invalid);

        assert.throws(
            () => validateRelease(invalid, envText, expected),
            { message: code }
        );

        record('Reject ' + name);
    }

    assert.throws(
        () => validateRelease(
            release,
            envText + '\nUNAPPROVED_KEY=test',
            expected
        ),
        { message: 'INVALID_RELEASE_ENV' }
    );

    record('Reject unknown environment key');

    assert.throws(
        () => validateRelease(
            release,
            envText + '\n' + envText.split('\n')[0],
            expected
        ),
        { message: 'INVALID_RELEASE_ENV' }
    );

    record('Reject duplicate environment key');

    assert.throws(
        () => validateRelease(
            release,
            envText.replace(
                INFRASTRUCTURE.postgres,
                NAMESPACE + 'postgres@' + digest
            ),
            expected
        ),
        { message: 'INFRASTRUCTURE_BASELINE_DRIFT' }
    );

    record('Reject infrastructure digest drift');

    assert.equal(passed, 16);

    console.log('SELF_TESTS=' + passed + '/16');
}

module.exports = {
    validateApplication,
    validateRelease,
    parseReleaseEnv,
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
        console.error('VALIDATION_FAILED');
        process.exitCode = 1;
    }
}
