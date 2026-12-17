'use strict';

/*
 * P04-S03-I01-B
 * Restricted read-only Docker command runner.
 *
 * No shell execution.
 * No arbitrary command or argument passthrough.
 * No registry authentication.
 * No deployment or rollback operations.
 */

const { spawnSync } = require('node:child_process');
const contracts = require('./contracts');

const DOCKER = '/usr/local/bin/docker';

const ENGINE_HOST = 'unix:///var/run/docker.sock';

const EXPECTED_ENGINE =
    '252d5696-645c-4659-856d-8e42b4e849b4';

const NETWORK =
    '954bf2e489510dd0ebe9a0dc5ac494bd563ae902bbe72e272abf1465c42eb988';

const VOLUME = 'capstone-dev_postgres_dev_data';

const TIMEOUT_MS = 15000;
const MAX_OUTPUT = 65536;

const OPERATIONS = Object.freeze([
    'ENGINE_ID',
    'SERVER_VERSION',
    'STORAGE_DRIVER',
    'DRIVER_STATUS',
    'CONTAINER_IDENTITY',
    'CONTAINER_HEALTH',
    'IMAGE_IDENTITY',
    'IMAGE_REPODIGESTS',
    'NETWORK_IDENTITY',
    'DEV_MEMBERS',
    'DEV_TOPOLOGY',
    'VOLUME_USERS',
    'DATABASE_SNAPSHOT',
    'VOLUME_IDENTITY',
    'COMPOSE_VERSION'
]);

const BASE_ARGS = Object.freeze([
    '--host',
    ENGINE_HOST
]);

function check(condition, code) {
    if (condition !== true) {
        throw new Error(code);
    }
}

function noParameters(parameters) {
    contracts.exactKeys(
        parameters, [], 'UNEXPECTED_PARAMETERS'
    );
}

function serviceParameter(parameters) {
    contracts.exactKeys(
        parameters,
        ['service'],
        'INVALID_SERVICE_PARAMETERS'
    );

    check(
        contracts.SERVICES.includes(parameters.service),
        'SERVICE_NOT_ALLOWED'
    );

    return parameters.service;
}

function containerName(parameters) {
    return 'capstone-dev-' +
        serviceParameter(parameters) + '-1';
}

function imageParameter(parameters) {
    contracts.exactKeys(
        parameters,
        ['service', 'reference'],
        'INVALID_IMAGE_PARAMETERS'
    );

    check(
        contracts.isReference(
            parameters.service,
            parameters.reference
        ),
        'IMAGE_REFERENCE_NOT_ALLOWED'
    );

    if (contracts.PROTECTED.includes(parameters.service)) {
        check(
            parameters.reference ===
                contracts.INFRASTRUCTURE[parameters.service],
            'PROTECTED_IMAGE_DRIFT'
        );
    }

    return parameters.reference;
}

function buildArguments(operation, parameters = {}) {
    check(
        OPERATIONS.includes(operation),
        'OPERATION_NOT_ALLOWED'
    );

    let args;

    switch (operation) {
        case 'ENGINE_ID':
            noParameters(parameters);
            args = ['info', '--format', '{{.ID}}'];
            break;

        case 'SERVER_VERSION':
            noParameters(parameters);
            args = ['version', '--format', '{{.Server.Version}}'];
            break;

        case 'STORAGE_DRIVER':
            noParameters(parameters);
            args = ['info', '--format', '{{.Driver}}'];
            break;

        case 'DRIVER_STATUS':
            noParameters(parameters);
            args = ['info', '--format', '{{json .DriverStatus}}'];
            break;

        case 'CONTAINER_IDENTITY':
            args = [
                'container', 'inspect', '--format',
                '{{.Id}}|{{.Image}}|{{.State.StartedAt}}|' +
                '{{.RestartCount}}|{{.State.Status}}',
                containerName(parameters)
            ];
            break;

        case 'CONTAINER_HEALTH':
            args = [
                'container', 'inspect', '--format',
                '{{if .State.Health}}' +
                '{{.State.Health.Status}}' +
                '{{else}}ABSENT{{end}}',
                containerName(parameters)
            ];
            break;

        case 'IMAGE_IDENTITY':
            args = [
                'image', 'inspect',
                imageParameter(parameters)
            ];
            break;

        case 'IMAGE_REPODIGESTS':
            args = [
                'image', 'inspect', '--format',
                '{{json .RepoDigests}}',
                imageParameter(parameters)
            ];
            break;

        case 'DEV_MEMBERS':
            noParameters(parameters);
            args = ['network', 'inspect', '--format',
                '{{range $id, $c := .Containers}}{{$id}} {{end}}', NETWORK];
            break;
        case 'VOLUME_USERS':
            noParameters(parameters);
            args = ['ps', '--all', '--no-trunc', '--quiet', '--filter', 'volume=' + VOLUME];
            break;
        case 'DEV_TOPOLOGY':
            args = ['container', 'inspect', '--format',
                '{{.Id}}|{{.HostConfig.Privileged}}|{{range .NetworkSettings.Networks}}{{.NetworkID}} {{end}}|' +
                '{{json .NetworkSettings.Ports}}|{{range .Mounts}}{{.Type}}:{{.Name}}:{{.Destination}}:{{.RW}};{{end}}',
                containerName(parameters)];
            break;
        case 'DATABASE_SNAPSHOT':
            noParameters(parameters);
            // A fixed program, no caller-supplied SQL or shell arguments.
            args = ['exec', 'capstone-dev-postgres-1', 'sh', '-c', [
                'exec psql -X -w -qAt -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" <<\'SQL\'',
                'BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;',
                "SET LOCAL statement_timeout = '4s';",
                "SET LOCAL TIME ZONE 'UTC';",
                "SELECT current_setting('transaction_read_only'), current_database(),",
                '  (SELECT system_identifier FROM pg_catalog.pg_control_system()),',
                "  count(*), md5(coalesce(string_agg(row_to_json(t)::text, '' ORDER BY t.id), ''))",
                'FROM public.todos t;',
                'ROLLBACK;',
                'SQL'
            ].join('\n')];
            break;
        case 'NETWORK_IDENTITY':
            noParameters(parameters);
            args = [
                'network', 'inspect', '--format',
                '{{.Id}}', NETWORK
            ];
            break;

        case 'VOLUME_IDENTITY':
            noParameters(parameters);
            args = [
                'volume', 'inspect', '--format',
                '{{.Name}}', VOLUME
            ];
            break;

        case 'COMPOSE_VERSION':
            noParameters(parameters);
            args = ['compose', 'version', '--short'];
            break;

        default:
            throw new Error('OPERATION_NOT_ALLOWED');
    }

    return Object.freeze([...BASE_ARGS, ...args]);
}

function processEnvironment() {
    // Deliberately exclude credential variables,
    // Docker overrides and proxy variables.
    //
    // Use a fixed Linux path rather than inheriting
    // arbitrary workspace-controlled PATH values.

    return {
        PATH: '/usr/local/bin:/usr/bin:/bin',
        HOME: '/home/jenkins',
        LANG: 'C',
        LC_ALL: 'C'
    };
}

function validateOutput(operation, output) {
    check(
        typeof output === 'string' &&
        output.length > 0 &&
        Buffer.byteLength(output, 'utf8') <= MAX_OUTPUT &&
        !/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(output),
        'INVALID_COMMAND_OUTPUT'
    );

    const value = output.trim();

    check(
        value.length > 0 &&
        !/[\r\n]/.test(value),
        'UNEXPECTED_OUTPUT_LINES'
    );

    switch (operation) {
        case 'ENGINE_ID':
            check(
                value === EXPECTED_ENGINE,
                'ENGINE_ID_MISMATCH'
            );
            break;

        case 'SERVER_VERSION':
        case 'COMPOSE_VERSION':
            check(
                /^v?\d+\.\d+\.\d+(?:[-+.][a-zA-Z0-9.-]+)?$/
                    .test(value),
                'INVALID_VERSION_OUTPUT'
            );
            break;

        case 'STORAGE_DRIVER':
            check(
                /^[a-zA-Z0-9_.-]+$/.test(value),
                'INVALID_STORAGE_DRIVER'
            );
            break;

        case 'DRIVER_STATUS': {
            const rows = JSON.parse(value);

            check(
                Array.isArray(rows) &&
                rows.every(row =>
                    Array.isArray(row) &&
                    row.length === 2 &&
                    row.every(field =>
                        typeof field === 'string'
                    )
                ),
                'INVALID_DRIVER_STATUS'
            );
            break;
        }

        case 'CONTAINER_IDENTITY':
            check(
                /^[a-f0-9]{64}\|sha256:[a-f0-9]{64}\|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z\|\d+\|(?:created|running|paused|restarting|removing|exited|dead)$/
                    .test(value),
                'INVALID_CONTAINER_IDENTITY'
            );
            break;

        case 'CONTAINER_HEALTH':
            check(
                ['healthy', 'unhealthy', 'starting', 'ABSENT']
                    .includes(value),
                'INVALID_HEALTH_OUTPUT'
            );
            break;

        case 'IMAGE_IDENTITY': {
            const fields = value.split('|');

            check(
                fields.length === 5 &&
                contracts.isDigest(fields[0]) &&
                /^[a-z0-9]+$/.test(fields[1]) &&
                /^[a-z0-9_]+$/.test(fields[2]) &&
                (
                    contracts.isDigest(fields[3]) ||
                    fields[3] === 'ABSENT'
                ) &&
                (
                    /^application\/vnd\.[a-zA-Z0-9.+-]+$/
                        .test(fields[4]) ||
                    fields[4] === 'ABSENT'
                ),
                'INVALID_IMAGE_IDENTITY'
            );
            break;
        }

        case 'IMAGE_REPODIGESTS': {
            const references = JSON.parse(value);

            check(
                Array.isArray(references) &&
                references.every(reference =>
                    typeof reference === 'string' &&
                    /^[^\s@]+@sha256:[a-f0-9]{64}$/
                        .test(reference)
                ),
                'INVALID_REPODIGESTS'
            );
            break;
        }

        case 'DEV_MEMBERS':
            check(/^[a-f0-9]{64}( [a-f0-9]{64}){3}$/.test(value), 'INVALID_DEV_MEMBERS');
            break;
        case 'DEV_TOPOLOGY':
            check(/^[a-f0-9]{64}\|false\|[a-f0-9]{64} \|[^|]+\|[^|]*$/.test(value),
                'INVALID_DEV_TOPOLOGY');
            break;
        case 'VOLUME_USERS':
            check(/^[a-f0-9]{64}$/.test(value), 'INVALID_VOLUME_USERS');
            break;
        case 'DATABASE_SNAPSHOT':
            check(/^on\|[A-Za-z0-9_-]+\|[1-9][0-9]{0,19}\|\d+\|[a-f0-9]{32}$/.test(value),
                'INVALID_DATABASE_SNAPSHOT');
            break;
        case 'NETWORK_IDENTITY':
            check(
                value === NETWORK,
                'NETWORK_ID_MISMATCH'
            );
            break;

        case 'VOLUME_IDENTITY':
            check(
                value === VOLUME,
                'VOLUME_IDENTITY_MISMATCH'
            );
            break;

        default:
            throw new Error('OPERATION_NOT_ALLOWED');
    }

    return value;
}

/*
 * INC-SCRIPT-023:
 * Structured image JSON is supported on both
 * reviewed Docker clients.
 *
 * Preserve containerd target identity semantics.
 * Never substitute image ID for missing descriptor data.
 */
function normalizeImageIdentity(output, parameters) {
    const reference = imageParameter(parameters);

    check(
        typeof output === 'string' &&
        output.length > 0 &&
        Buffer.byteLength(output, 'utf8') <= MAX_OUTPUT,
        'INVALID_IMAGE_JSON_OUTPUT'
    );

    let decoded;

    try {
        decoded = JSON.parse(output);
    } catch (_) {
        throw new Error('INVALID_IMAGE_JSON');
    }

    check(
        Array.isArray(decoded) &&
        decoded.length === 1 &&
        decoded[0] !== null &&
        typeof decoded[0] === 'object' &&
        !Array.isArray(decoded[0]),
        'INVALID_IMAGE_JSON_CARDINALITY'
    );

    const image = decoded[0];
    const descriptor = image.Descriptor;

    check(
        descriptor !== null &&
        typeof descriptor === 'object' &&
        !Array.isArray(descriptor),
        'IMAGE_DESCRIPTOR_REQUIRED'
    );

    const expectedDigest =
        reference.slice(reference.indexOf('@') + 1);

    check(
        contracts.isDigest(image.Id) &&
        image.Id === expectedDigest,
        'IMAGE_TARGET_ID_MISMATCH'
    );

    check(
        image.Os === 'linux' &&
        image.Architecture === 'amd64',
        'IMAGE_PLATFORM_MISMATCH'
    );

    check(
        contracts.isDigest(descriptor.digest) &&
        descriptor.digest === expectedDigest,
        'IMAGE_DESCRIPTOR_DIGEST_MISMATCH'
    );

    check(
        descriptor.mediaType ===
            'application/vnd.oci.image.manifest.v1+json',
        'IMAGE_DESCRIPTOR_MEDIA_TYPE_MISMATCH'
    );

    check(
        Array.isArray(image.RepoDigests) &&
        image.RepoDigests.every(item =>
            typeof item === 'string'
        ) &&
        image.RepoDigests.filter(item =>
            item === reference
        ).length === 1,
        'IMAGE_PINNED_REPODIGEST_MISMATCH'
    );

    return validateOutput('IMAGE_IDENTITY', [
        image.Id,
        image.Os,
        image.Architecture,
        descriptor.digest,
        descriptor.mediaType
    ].join('|'));
}

function createReadOnlyRunner() {
    function execute(operation, parameters = {}) {
        const args = buildArguments(
            operation,
            parameters
        );

        // Live read-only operations are restricted to
        // the reviewed Linux agent execution identity.

        check(
            process.platform === 'linux' &&
            typeof process.getuid === 'function' &&
            process.getuid() === 1000 &&
            typeof process.getgid === 'function' &&
            process.getgid() === 1000,
            'INVALID_EXECUTION_IDENTITY'
        );

        let result;

        try {
            result = spawnSync(DOCKER, args, {
                cwd: '/',
                env: processEnvironment(),
                shell: false,
                encoding: 'utf8',
                timeout: TIMEOUT_MS,
                killSignal: 'SIGKILL',
                maxBuffer: MAX_OUTPUT,
                stdio: ['ignore', 'pipe', 'pipe']
            });
        } catch (_) {
            throw new Error('COMMAND_START_FAILED');
        }

        if (result.error) {
            if (result.error.code === 'ETIMEDOUT') {
                throw new Error('COMMAND_TIMEOUT');
            }

            if (result.error.code === 'ENOBUFS') {
                throw new Error('COMMAND_OUTPUT_LIMIT');
            }

            throw new Error('COMMAND_EXECUTION_ERROR');
        }

        check(
            result.signal === null &&
            result.status === 0,
            'COMMAND_NONZERO_EXIT'
        );

        check(
            typeof result.stderr === 'string' &&
            result.stderr.trim() === '',
            'UNEXPECTED_COMMAND_STDERR'
        );

        // Raw stderr is never returned or logged.
        // Only operation-specific metadata is returned.

        const output = operation === 'IMAGE_IDENTITY'
            ? normalizeImageIdentity(
                result.stdout,
                parameters
            )
            : validateOutput(
                operation,
                result.stdout
            );

        return Object.freeze({
            operation,
            exitCode: 0,
            output,
            readOnly: true,
            deploymentAuthorized: false
        });
    }

    return Object.freeze({ execute });
}

module.exports = Object.freeze({
    OPERATIONS,
    EXPECTED_ENGINE,
    TIMEOUT_MS,
    MAX_OUTPUT,
    buildArguments,
    validateOutput,
    normalizeImageIdentity,
    createReadOnlyRunner
});
