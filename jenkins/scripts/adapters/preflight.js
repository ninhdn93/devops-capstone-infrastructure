'use strict';

/*
 * P04-S03-I01-C01
 *
 * Read-only DEV runtime observation.
 *
 * This module does not establish trusted authorization,
 * registry provenance, scan eligibility or database safety.
 *
 * Successful observation never authorizes deployment.
 */

const contracts = require('./contracts');
const commands = require('./command-runner');
const {isDeepStrictEqual} = require('node:util');
const {verifyBinding} = require('../scan-binding');
const {validateRelease} = require('../validate-release');
const {fetchManifests} = require('./registry');

const ENGINE = commands.EXPECTED_ENGINE;

const NETWORK =
    '954bf2e489510dd0ebe9a0dc5ac494bd563ae902bbe72e272abf1465c42eb988';

const VOLUME = 'capstone-dev_postgres_dev_data';

const MEDIA =
    'application/vnd.oci.image.manifest.v1+json';

const REQUIRED_EVIDENCE = Object.freeze([
    'RELEASE_BYTES_BINDING',
    'REGISTRY_CONTENT_BINDING',
    'SCAN_IDENTITY_BINDING',
    'DATABASE_IDENTITY',
    'TRUSTED_AUTHORIZATION',
    'PERSISTENT_LOCK_OWNERSHIP',
    'PROTECTED_TOPOLOGY_BINDING'
]);

function check(condition, code) {
    if (condition !== true) {
        throw new Error(code);
    }
}

/*
 * Require plain data objects.
 * Reject accessors, custom prototypes, symbols,
 * non-enumerable properties and unexpected keys.
 *
 * This is not a sandbox against malicious in-process
 * JavaScript or Proxy objects.
 */

function plainRecord(value, keys, code) {
    check(
        value !== null &&
        typeof value === 'object' &&
        !Array.isArray(value) &&
        Object.getPrototypeOf(value) === Object.prototype,
        code
    );

    const actual = Reflect.ownKeys(value);

    check(
        actual.length === keys.length &&
        keys.every(key => actual.includes(key)),
        code
    );

    const result = {};

    for (const key of keys) {
        const descriptor =
            Object.getOwnPropertyDescriptor(value, key);

        check(
            descriptor !== undefined &&
            descriptor.enumerable === true &&
            Object.prototype.hasOwnProperty.call(
                descriptor, 'value'
            ),
            code
        );

        result[key] = descriptor.value;
    }

    return result;
}

function cleanString(value, code) {
    check(
        typeof value === 'string' &&
        value.length > 0 &&
        value === value.trim() &&
        !/[\x00-\x20\x7f]/.test(value),
        code
    );

    return value;
}

function strictImageSet(value) {
    const record = plainRecord(
        value,
        contracts.SERVICES,
        'INVALID_PREFLIGHT_IMAGE_SET'
    );

    for (const service of contracts.SERVICES) {
        cleanString(
            record[service],
            'INVALID_IMAGE_REFERENCE_TEXT'
        );
    }

    return contracts.validateImageSet(record);
}

function strictContext(value) {
    const record = plainRecord(
        value,
        [
            'authorizationId',
            'releaseSha256',
            'buildNumber'
        ],
        'INVALID_PREFLIGHT_CONTEXT'
    );

    for (const key of Object.keys(record)) {
        cleanString(record[key], 'INVALID_CONTEXT_TEXT');
    }

    return contracts.validateContext(record);
}

/*
 * Preserve the exact timestamp string, including
 * nanosecond precision. Never round through Date.
 */

function parseLifecycle(output) {
    cleanString(output, 'INVALID_LIFECYCLE_TEXT');

    const fields = output.split('|');

    check(
        fields.length === 5,
        'INVALID_LIFECYCLE_CARDINALITY'
    );

    const [
        containerId,
        imageId,
        startedAt,
        restartCount,
        state
    ] = fields;

    check(
        /^[a-f0-9]{64}$/.test(containerId) &&
        contracts.isDigest(imageId) &&
        /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/
            .test(startedAt) &&
        /^(0|[1-9][0-9]*)$/.test(restartCount) &&
        Number.isSafeInteger(Number(restartCount)) &&
        state === 'running',
        'INVALID_RUNNING_LIFECYCLE'
    );

    return Object.freeze({
        containerId,
        imageId,
        startedAt,
        restartCount,
        state
    });
}

function validateInput(input) {
    const record = plainRecord(
        input,
        [
            'context',
            'currentImages',
            'targetImages',
            'expectedRuntime'
        ],
        'INVALID_PREFLIGHT_INPUT'
    );

    const context = strictContext(record.context);
    const currentImages = strictImageSet(record.currentImages);
    const targetImages = strictImageSet(record.targetImages);

    const expectedRuntime = plainRecord(
        record.expectedRuntime,
        contracts.SERVICES,
        'INVALID_EXPECTED_RUNTIME'
    );

    const containerIds = new Set();

    for (const service of contracts.SERVICES) {
        const lifecycle =
            parseLifecycle(expectedRuntime[service]);

        const expectedDigest =
            currentImages[service].split('@')[1];

        check(
            lifecycle.imageId === expectedDigest,
            'EXPECTED_RUNTIME_IMAGE_MISMATCH'
        );

        check(
            !containerIds.has(lifecycle.containerId),
            'DUPLICATE_EXPECTED_CONTAINER'
        );

        containerIds.add(lifecycle.containerId);
    }

    return Object.freeze({
        context,
        currentImages,
        targetImages,
        expectedRuntime: Object.freeze(expectedRuntime)
    });
}

/*
 * Factory accepts only the reviewed command runner
 * interface. Dependency injection is for testing.
 *
 * A caller-supplied runner is not independently trusted
 * merely because it returns a valid result object.
 */

function createRuntimeObserver(
    runner = commands.createReadOnlyRunner(),
    registryRequest = globalThis.fetch,
    readApproval
) {
    check(
        runner !== null &&
        typeof runner === 'object' &&
        typeof runner.execute === 'function',
        'INVALID_READ_ONLY_RUNNER'
    );

    function execute(operation, parameters = {}) {
        const result =
            runner.execute(operation, parameters);

        const record = plainRecord(
            result,
            [
                'operation',
                'exitCode',
                'output',
                'readOnly',
                'deploymentAuthorized'
            ],
            'INVALID_PREFLIGHT_RUNNER_RESULT'
        );

        check(
            record.operation === operation &&
            record.exitCode === 0 &&
            record.readOnly === true &&
            record.deploymentAuthorized === false &&
            typeof record.output === 'string',
            'READ_ONLY_RESULT_REQUIRED'
        );

        return record.output;
    }

    function assertEngine() {
        check(
            execute('ENGINE_ID') === ENGINE,
            'PREFLIGHT_ENGINE_MISMATCH'
        );
    }

    /*
     * Recheck Engine identity before every metadata
     * operation. This reduces, but does not eliminate,
     * time-of-check/time-of-use exposure.
     */

    function read(operation, parameters = {}) {
        assertEngine();
        return execute(operation, parameters);
    }

    function exact(operation, expected, code) {
        const value = read(operation);

        check(value === expected, code);

        return value;
    }

    function readEnvironment() {
        const serverVersion = exact(
            'SERVER_VERSION',
            '29.9.2',
            'SERVER_VERSION_DRIFT'
        );

        const storageDriver = exact(
            'STORAGE_DRIVER',
            'overlayfs',
            'STORAGE_DRIVER_DRIFT'
        );

        let driverStatus;

        try {
            driverStatus = JSON.parse(
                read('DRIVER_STATUS')
            );
        } catch (_) {
            throw new Error('INVALID_DRIVER_EVIDENCE');
        }

        check(
            Array.isArray(driverStatus) &&
            driverStatus.every(row =>
                Array.isArray(row) &&
                row.length === 2 &&
                row.every(field =>
                    typeof field === 'string'
                )
            ),
            'INVALID_DRIVER_EVIDENCE'
        );

        const driverTypes = driverStatus.filter(
            row => row[0] === 'driver-type'
        );

        check(
            driverTypes.length === 1 &&
            driverTypes[0][1] ===
                'io.containerd.snapshotter.v1',
            'CONTAINERD_DRIVER_REQUIRED'
        );

        const networkId = exact(
            'NETWORK_IDENTITY',
            NETWORK,
            'DEV_NETWORK_DRIFT'
        );

        const volumeName = exact(
            'VOLUME_IDENTITY',
            VOLUME,
            'DEV_VOLUME_DRIFT'
        );

        const composeVersion = read('COMPOSE_VERSION');

        check(
            composeVersion === '5.6.1' ||
            composeVersion === 'v5.6.1',
            'COMPOSE_VERSION_DRIFT'
        );

        return Object.freeze({
            engineId: ENGINE,
            serverVersion,
            storageDriver,
            driverType: driverTypes[0][1],
            networkId,
            volumeName,
            composeVersion
        });
    }

    function readRuntime(expected) {
        const observations = {};

        for (const service of contracts.SERVICES) {
            const raw = read(
                'CONTAINER_IDENTITY',
                {service}
            );

            check(
                raw === expected.expectedRuntime[service],
                'CONTAINER_LIFECYCLE_DRIFT'
            );

            const lifecycle = parseLifecycle(raw);

            check(
                lifecycle.imageId ===
                    expected.currentImages[service]
                        .split('@')[1],
                'RUNNING_IMAGE_DRIFT'
            );

            const health = read(
                'CONTAINER_HEALTH',
                {service}
            );

            check(
                health === 'healthy',
                'SERVICE_NOT_HEALTHY'
            );

            observations[service] = Object.freeze({
                ...lifecycle,
                health
            });
        }

        return Object.freeze(observations);
    }

    function readImage(service, reference) {
        const parameters = {service, reference};

        const output = read(
            'IMAGE_IDENTITY',
            parameters
        );

        const fields = output.split('|');
        const digest = reference.split('@')[1];

        check(
            fields.length === 5 &&
            fields[0] === digest &&
            fields[1] === 'linux' &&
            fields[2] === 'amd64' &&
            fields[3] === digest &&
            fields[4] === MEDIA,
            'LOCAL_IMAGE_IDENTITY_MISMATCH'
        );

        let repoDigests;

        try {
            repoDigests = JSON.parse(
                read('IMAGE_REPODIGESTS', parameters)
            );
        } catch (_) {
            throw new Error('INVALID_REPODIGEST_EVIDENCE');
        }

        check(
            Array.isArray(repoDigests) &&
            repoDigests.every(item =>
                typeof item === 'string' &&
                /^[^\s@]+@sha256:[a-f0-9]{64}$/.test(item) &&
                item === item.trim()
            ) &&
            repoDigests.filter(
                item => item === reference
            ).length === 1,
            'LOCAL_PINNED_REFERENCE_MISMATCH'
        );

        return Object.freeze({
            reference,
            imageId: fields[0],
            platform: fields[1] + '/' + fields[2],
            descriptorDigest: fields[3],
            mediaType: fields[4],
            repoDigestMatched: true
        });
    }

    function readImageSets(expected) {
        const current = {};
        const target = {};

        for (const service of contracts.SERVICES) {
            const currentRef =
                expected.currentImages[service];

            const targetRef =
                expected.targetImages[service];

            current[service] =
                readImage(service, currentRef);

            target[service] =
                currentRef === targetRef
                    ? current[service]
                    : readImage(service, targetRef);
        }

        return Object.freeze({
            current: Object.freeze(current),
            target: Object.freeze(target)
        });
    }

    function verifyProtected(runtime, database) {
        const ids = contracts.SERVICES.map(k => runtime[k].containerId).sort();
        check(isDeepStrictEqual(read('DEV_MEMBERS').trim().split(' ').sort(), ids),
            'DEV_MEMBERSHIP_DRIFT');
        check(read('VOLUME_USERS') === runtime.postgres.containerId, 'DATABASE_VOLUME_SHARED');
        const expectedPorts = {
            backend: {'5000/tcp': null}, frontend: {'3000/tcp': null},
            postgres: {'5432/tcp': null}, nginx: {'80/tcp': [{HostIp: '127.0.0.1', HostPort: '3001'}]}
        };
        for (const service of contracts.SERVICES) {
            const fields = read('DEV_TOPOLOGY', {service}).split('|');
            const mounts = service === 'postgres'
                ? 'volume:' + VOLUME + ':/var/lib/postgresql/data:true;' : '';
            check(fields.length === 5 && fields[0] === runtime[service].containerId &&
                fields[1] === 'false' && fields[2].trim() === NETWORK && fields[4] === mounts,
                'PROTECTED_TOPOLOGY_DRIFT');
            let ports;
            try { ports = JSON.parse(fields[3]); } catch { throw new Error('INVALID_PORT_METADATA'); }
            check(isDeepStrictEqual(ports, expectedPorts[service]), 'DEV_PORT_DRIFT');
        }
        const snapshot = read('DATABASE_SNAPSHOT');
        check(snapshot === ['on', database.name, database.clusterId, database.databaseFingerprint].join('|'),
            'DATABASE_IDENTITY_DRIFT');
    }

    function databaseBaseline(value) {
        const record = plainRecord(value, ['name', 'clusterId', 'databaseFingerprint'],
            'INVALID_DATABASE_BASELINE');
        check(typeof record.name === 'string' && /^[A-Za-z0-9_-]+$/.test(record.name),
            'INVALID_DATABASE_NAME');
        contracts.validateDatabaseIdentity({clusterId: record.clusterId,
            databaseFingerprint: record.databaseFingerprint});
        return Object.freeze(record);
    }

    function observeProtected(input, database) {
        return inspect(validateInput(input), null, false, databaseBaseline(database));
    }

    function observe(input) {
        return inspect(validateInput(input), null);
    }

    // Pins, build metadata and the clock must come from outside the artifacts.
    // The caller remains responsible for authenticating those inputs.
    function observeWithEvidence(input, evidence) {
        const {manifests, ...artifacts} = plainRecord(evidence,
            ['releaseBytes', 'bindingBytes', 'bindingSha256', 'manifests', 'envText', 'build'],
            'INVALID_RELEASE_EVIDENCE');
        const raw = plainRecord(manifests, ['backend', 'frontend'], 'INVALID_MANIFESTS');
        return prepare(input, artifacts).finish(raw, false);
    }

    // No caller-supplied manifests or verification flags on the live path.
    async function observeWithRegistry(input, evidence, credentials, database) {
        const baseline = database === undefined ? null : databaseBaseline(database);
        const {targets, finish} = prepare(input, evidence);
        const manifests = await fetchManifests(targets, credentials, registryRequest);
        return finish(manifests, true, baseline);
    }

    function prepare(input, evidence) {
        const expected = validateInput(input);
        const record =
            plainRecord(evidence, ['releaseBytes', 'bindingBytes', 'bindingSha256',
                'envText', 'build'], 'INVALID_RELEASE_EVIDENCE');
        const {bindingSha256, envText, build} = record;
        check(Buffer.isBuffer(record.releaseBytes) && Buffer.isBuffer(record.bindingBytes),
            'BUFFER_REQUIRED');
        // Snapshot both pins' inputs before the first asynchronous registry read.
        const releaseBytes = Buffer.from(record.releaseBytes);
        const bindingBytes = Buffer.from(record.bindingBytes);
        const meta = plainRecord(build, ['jobName', 'buildNumber', 'buildUrl',
            'buildStartedAt', 'backendSha', 'frontendSha'], 'INVALID_BUILD_METADATA');
        check(contracts.sha256Bytes(releaseBytes) === expected.context.releaseSha256,
            'RELEASE_BYTES_MISMATCH');
        check(contracts.sha256Bytes(bindingBytes) === bindingSha256, 'BINDING_BYTES_MISMATCH');
        check(meta.buildNumber === expected.context.buildNumber, 'BUILD_CONTEXT_MISMATCH');
        let release;
        try {
            release = JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(releaseBytes));
        } catch {
            throw new Error('INVALID_RELEASE_BYTES');
        }
        const validate = () => validateRelease(release, envText, {...meta, now: Date.now()});
        const {images} = validate();
        check(contracts.SERVICES.every(name => images[name] === expected.targetImages[name]),
            'RELEASE_TARGET_MISMATCH');
        function finish(raw, remote, database) {
            if (remote) validate();
            verifyBinding(releaseBytes, bindingBytes, raw, {
                JOB_NAME: meta.jobName, BUILD_NUMBER: meta.buildNumber, BUILD_URL: meta.buildUrl,
                BACKEND_GIT_SHA: meta.backendSha, FRONTEND_GIT_SHA: meta.frontendSha
            });
            const result = inspect(expected, bindingSha256, remote, database);
            validate(); // The release can expire during runtime observation.
            return result;
        }
        return {targets: expected.targetImages, finish, context: expected.context,
            pins: {build: meta, bindingSha256}};
    }

    // Only the trusted caller that already owns the persistent lock can use
    // this path. Never pass an owner through a CLI, log, artifact or result.
    async function observeLocked(input, evidence, credentials, owner) {
        const {verifyApproval} = require('./approval');
        const {context, pins, targets, finish} = prepare(input, evidence);
        const identity = plainRecord(owner, ['authorizationId', 'jobName', 'buildNumber',
            'infrastructureCommit', 'releaseSha256', 'lockToken'], 'INVALID_LOCK_CONTEXT');
        const verify = () => verifyApproval(context, pins, identity, readApproval);
        const approval = verify();
        const baseline = databaseBaseline(approval.database);
        const raw = await fetchManifests(targets, credentials, registryRequest);
        check(isDeepStrictEqual(approval, verify()), 'APPROVAL_DRIFT');
        const observed = finish(raw, true, baseline);
        check(isDeepStrictEqual(approval, verify()), 'APPROVAL_DRIFT');
        const reviewed = ['TRUSTED_AUTHORIZATION', 'PERSISTENT_LOCK_OWNERSHIP',
            'SCAN_IDENTITY_BINDING'];
        return Object.freeze({...observed,
            status: 'REVIEWED_PREFLIGHT_COMPLETE',
            authorizationSourceVerified: true,
            lockOwnershipVerified: true,
            scanIdentityVerified: true,
            scanIdentitySource: 'REVIEWED_BINDING',
            pendingEvidence: Object.freeze(observed.pendingEvidence.filter(k => !reviewed.includes(k)))
        });
    }

    function inspect(expected, bindingSha256, remote = false, database = null) {

        assertEngine();

        const environmentBefore = readEnvironment();
        const runtimeBefore = readRuntime(expected);
        if (database) verifyProtected(runtimeBefore, database);
        const imagesBefore = readImageSets(expected);

        const plan = contracts.buildApplicationPlan(
            expected.currentImages,
            expected.targetImages
        );

        /*
         * Repeat observations to detect persistent drift
         * across the inspection window.
         */

        const imagesAfter = readImageSets(expected);
        const runtimeAfter = readRuntime(expected);
        if (database) verifyProtected(runtimeAfter, database);
        const environmentAfter = readEnvironment();

        assertEngine();

        check(
            JSON.stringify(environmentBefore) ===
                JSON.stringify(environmentAfter),
            'ENVIRONMENT_OBSERVATION_DRIFT'
        );

        check(
            JSON.stringify(runtimeBefore) ===
                JSON.stringify(runtimeAfter),
            'RUNTIME_OBSERVATION_DRIFT'
        );

        check(
            JSON.stringify(imagesBefore) ===
                JSON.stringify(imagesAfter),
            'IMAGE_OBSERVATION_DRIFT'
        );

        /*
         * These are scoped metadata observations only.
         *
         * Network and volume existence do not prove
         * container attachment or database identity.
         *
         * Local image identity does not prove registry
         * content, config blob identity or scan results.
         */

        return Object.freeze({
            schemaVersion: 1,
            mode: 'RUNTIME_OBSERVATION_ONLY',
            environment: 'DEV',

            status: 'RUNTIME_OBSERVATION_COMPLETE',
            deploymentEligibility: 'BLOCKED',

            context: expected.context,

            runtimeEnvironment: environmentAfter,
            runtime: runtimeAfter,

            currentImages: expected.currentImages,
            targetImages: expected.targetImages,

            localImageObservations: imagesAfter,

            applicationPlan: plan,

            runtimeMetadataMatched: true,
            localImageIdentityMatched: true,
            protectedImagePinsMatched: true,

            ...(bindingSha256 ? {scanBindingMatched: true, bindingSha256} : {}),
            releaseBytesVerified: Boolean(bindingSha256),
            registryContentVerified: remote,
            scanIdentityVerified: false,
            databaseIdentityVerified: Boolean(database),
            protectedTopologyVerified: Boolean(database),
            authorizationSourceVerified: false,
            lockOwnershipVerified: false,

            pendingEvidence: Object.freeze(REQUIRED_EVIDENCE.filter(key =>
                !(bindingSha256 && key === 'RELEASE_BYTES_BINDING') &&
                !(remote && key === 'REGISTRY_CONTENT_BINDING') &&
                !(database && ['DATABASE_IDENTITY', 'PROTECTED_TOPOLOGY_BINDING'].includes(key)))),

            automaticRollback: false,
            deploymentAuthorized: false
        });
    }

    return Object.freeze({observe, observeProtected, observeWithEvidence, observeWithRegistry, observeLocked});
}

module.exports = Object.freeze({
    REQUIRED_EVIDENCE,
    parseLifecycle,
    validateInput,
    createRuntimeObserver
});
