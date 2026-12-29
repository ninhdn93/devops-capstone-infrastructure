'use strict';

// This allowlist is reviewed source, never an environment-supplied policy.
const jobs = Object.freeze(['capstone-ci', 'capstone-ci-release']);
const allowed = name => typeof name === 'string' && jobs.includes(name);
function validBuildUrl(value, job, build) {
    if (!allowed(job) || typeof build !== 'string' || !/^[1-9][0-9]*$/.test(build)) return false;
    try {
        const url = new URL(value);
        return typeof value === 'string' && ['http:', 'https:'].includes(url.protocol) &&
            !url.username && !url.password && !url.search && !url.hash &&
            url.pathname === '/job/' + job + '/' + build + '/';
    } catch { return false; }
}
function validScanBuildUrl(value, job, build) {
    if (validBuildUrl(value, job, build)) return true;
    if (job !== 'capstone-ci-git-trigger-test' || typeof build !== 'string' || !/^[1-9][0-9]*$/.test(build)) return false;
    try {
        const url = new URL(value);
        return typeof value === 'string' && ['http:', 'https:'].includes(url.protocol) &&
            !url.username && !url.password && !url.search && !url.hash &&
            url.pathname === '/job/' + job + '/' + build + '/';
    } catch { return false; }
}
function assertPublishContext(env) {
    if (!validBuildUrl(env.BUILD_URL, env.JOB_NAME, env.BUILD_NUMBER)) {
        throw new Error('INVALID_PUBLISH_CONTEXT');
    }
}
function imageTag(service, revision, job, build) {
    if (!['backend','frontend'].includes(service) || !/^[a-f0-9]{40}$/.test(revision) ||
        !allowed(job) || typeof build !== 'string' || !/^[1-9][0-9]*$/.test(build)) {
        throw new Error('INVALID_IMAGE_TAG_CONTEXT');
    }
    const suffix = job === 'capstone-ci-release' ? '-release-' + build : '';
    return 'ghcr.io/ninhdn93/capstone-' + service + ':' + revision + suffix;
}
module.exports = Object.freeze({allowed, validBuildUrl, validScanBuildUrl, assertPublishContext, imageTag});
if (require.main === module) {
    try {
        assertPublishContext(process.env);
        if (process.argv.length === 3) {
            const service = process.argv[2];
            console.log(imageTag(service, process.env[service.toUpperCase() + '_GIT_SHA'],
                process.env.JOB_NAME, process.env.BUILD_NUMBER));
        } else if (process.argv.length !== 2) throw new Error('INVALID_ARGUMENTS');
    }
    catch { console.error('INVALID_PUBLISH_CONTEXT'); process.exitCode = 1; }
}
