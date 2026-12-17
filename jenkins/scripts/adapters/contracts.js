'use strict';

/*
 * P04-S03-I01-A
 * Pure deployment contract validation.
 * No live execution or deployment authorization.
 */

const crypto = require('node:crypto');

const SERVICES = Object.freeze([
    'backend', 'frontend', 'nginx', 'postgres'
]);

const APPLICATIONS = Object.freeze([
    'backend', 'frontend'
]);

const PROTECTED = Object.freeze([
    'nginx', 'postgres'
]);

const NAMESPACE = 'ghcr.io/ninhdn93/capstone-';

const DIGEST = /^sha256:[a-f0-9]{64}$/;
const SHA256 = /^[a-f0-9]{64}$/;
const FINGERPRINT = /^\d+\|[a-f0-9]{32}$/;

const INFRASTRUCTURE = Object.freeze({
    nginx: NAMESPACE + 'nginx@sha256:' +
        '1bd9f4930727a907a603e5f112d3871c7dbc3be1d79c0271a6ed24c7adfb313d',

    postgres: NAMESPACE + 'postgres@sha256:' +
        'df1dded8abe2d101a7550fcf40ba0f042fcf9cdbbdc771ae006d59c6678a8857'
});

const STATE_ROOT = '/var/lib/capstone/deployment-state';

function requireCondition(condition, code) {
    if (condition !== true) {
        throw new Error(code);
    }
}

function exactKeys(value, keys, code) {
    requireCondition(
        value !== null &&
        typeof value === 'object' &&
        !Array.isArray(value) &&
        Object.keys(value).length === keys.length &&
        keys.every(key =>
            Object.prototype.hasOwnProperty.call(value, key)
        ),
        code
    );
}

function isDigest(value) {
    return typeof value === 'string' && DIGEST.test(value);
}

function isSha256(value) {
    return typeof value === 'string' && SHA256.test(value);
}

function isReference(service, value) {
    if (!SERVICES.includes(service) ||
        typeof value !== 'string') {
        return false;
    }

    const prefix = NAMESPACE + service + '@';

    return value.startsWith(prefix) &&
        isDigest(value.slice(prefix.length));
}

function validateImageSet(images) {
    exactKeys(images, SERVICES, 'INVALID_IMAGE_SET');

    const result = {};

    for (const service of SERVICES) {
        requireCondition(
            isReference(service, images[service]),
            'INVALID_PINNED_REFERENCE'
        );

        result[service] = images[service];
    }

    for (const service of PROTECTED) {
        requireCondition(
            result[service] === INFRASTRUCTURE[service],
            'PROTECTED_IMAGE_DRIFT'
        );
    }

    return Object.freeze(result);
}

function validateContext(context) {
    exactKeys(context, [
        'authorizationId',
        'releaseSha256',
        'buildNumber'
    ], 'INVALID_CONTEXT');

    requireCondition(
        typeof context.authorizationId === 'string' &&
        /^AUTH-DEV-DEPLOY-[A-Z0-9-]{1,64}$/
            .test(context.authorizationId),
        'INVALID_AUTHORIZATION_ID'
    );

    requireCondition(
        isSha256(context.releaseSha256),
        'INVALID_RELEASE_SHA256'
    );

    requireCondition(
        typeof context.buildNumber === 'string' &&
        /^[1-9][0-9]*$/.test(context.buildNumber),
        'INVALID_BUILD_NUMBER'
    );

    // Structural validation is not authorization.
    return Object.freeze({
        authorizationId: context.authorizationId,
        releaseSha256: context.releaseSha256,
        buildNumber: context.buildNumber
    });
}

function validateApplicationDescriptor(service, descriptor) {
    requireCondition(
        APPLICATIONS.includes(service),
        'INVALID_APPLICATION'
    );

    exactKeys(descriptor, [
        'reference',
        'digest',
        'configDigest',
        'platform'
    ], 'INVALID_DESCRIPTOR_SCHEMA');

    requireCondition(
        isReference(service, descriptor.reference) &&
        isDigest(descriptor.digest) &&
        isDigest(descriptor.configDigest) &&
        descriptor.reference ===
            NAMESPACE + service + '@' + descriptor.digest &&
        descriptor.platform === 'linux/amd64',
        'INVALID_APPLICATION_DESCRIPTOR'
    );

    return Object.freeze({
        reference: descriptor.reference,
        digest: descriptor.digest,
        configDigest: descriptor.configDigest,
        platform: descriptor.platform
    });
}

function validateDatabaseIdentity(value) {
    exactKeys(value, [
        'clusterId',
        'databaseFingerprint'
    ], 'INVALID_DATABASE_IDENTITY');

    requireCondition(
        typeof value.clusterId === 'string' &&
        /^[1-9][0-9]{0,19}$/.test(value.clusterId) &&
        BigInt(value.clusterId) <= 18446744073709551615n,
        'INVALID_CLUSTER_ID'
    );

    requireCondition(
        typeof value.databaseFingerprint === 'string' &&
        FINGERPRINT.test(value.databaseFingerprint),
        'INVALID_DATABASE_FINGERPRINT'
    );

    return Object.freeze({
        clusterId: value.clusterId,
        databaseFingerprint: value.databaseFingerprint
    });
}

function buildApplicationPlan(current, target) {
    const before = validateImageSet(current);
    const after = validateImageSet(target);

    const changes = APPLICATIONS
        .filter(service => before[service] !== after[service])
        .map(service => Object.freeze({
            service,
            previousReference: before[service],
            targetReference: after[service]
        }));

    // A plan is descriptive only. Never grants execution.
    return Object.freeze({
        environment: 'DEV',
        currentImages: before,
        targetImages: after,
        changes: Object.freeze(changes),
        protectedServices: PROTECTED,
        automaticRollback: false,
        deploymentAuthorized: false
    });
}

function sha256Bytes(bytes) {
    requireCondition(
        Buffer.isBuffer(bytes),
        'BUFFER_REQUIRED'
    );

    return crypto.createHash('sha256')
        .update(bytes)
        .digest('hex');
}

module.exports = Object.freeze({
    SERVICES,
    APPLICATIONS,
    PROTECTED,
    INFRASTRUCTURE,
    STATE_ROOT,
    exactKeys,
    isDigest,
    isSha256,
    isReference,
    validateImageSet,
    validateContext,
    validateApplicationDescriptor,
    validateDatabaseIdentity,
    buildApplicationPlan,
    sha256Bytes
});
