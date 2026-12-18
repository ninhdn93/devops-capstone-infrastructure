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
function assertPublishContext(env) {
    if (!validBuildUrl(env.BUILD_URL, env.JOB_NAME, env.BUILD_NUMBER)) {
        throw new Error('INVALID_PUBLISH_CONTEXT');
    }
}
module.exports = Object.freeze({allowed, validBuildUrl, assertPublishContext});
if (require.main === module) {
    try { assertPublishContext(process.env); }
    catch { console.error('INVALID_PUBLISH_CONTEXT'); process.exitCode = 1; }
}
