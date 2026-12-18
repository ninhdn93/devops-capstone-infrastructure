'use strict';
// Read-only authenticated check. A failed lookup is not automatically absence.
const policy = require('./job-policy');
function checkAbsent(env, run) {
    policy.assertPublishContext(env);
    if (env.JOB_NAME !== 'capstone-ci-release') throw Error('CANDIDATE_JOB_REQUIRED');
    for (const service of ['backend','frontend']) {
        const key = service.toUpperCase();
        const ref = policy.imageTag(service, env[key + '_GIT_SHA'], env.JOB_NAME, env.BUILD_NUMBER);
        if (env['GHCR_' + key + '_IMAGE'] !== ref) throw Error('CANDIDATE_TAG_MISMATCH');
        const result = run('docker', ['manifest','inspect',ref], {
            shell:false,encoding:'utf8',timeout:30000,maxBuffer:1024*1024
        });
        if (result.error || result.signal) throw Error('REGISTRY_CHECK_UNAVAILABLE');
        if (result.status === 0) throw Error('CANDIDATE_TAG_ALREADY_EXISTS');
        // Auth/network/rate-limit failures are never treated as missing tags.
        if (result.status !== 1 ||
            !/^(?:manifest unknown|no such manifest: [^\r\n]+)\s*$/i.test(result.stderr || '')) {
            throw Error('REGISTRY_ABSENCE_UNPROVEN');
        }
    }
}
module.exports = {checkAbsent};
if(require.main===module) {
    try { checkAbsent(process.env,require('node:child_process').spawnSync); }
    catch(e) { console.error(/^[A-Z_]+$/.test(e.message)?e.message:'PUBLICATION_CHECK_FAILED');process.exitCode=1; }
}
