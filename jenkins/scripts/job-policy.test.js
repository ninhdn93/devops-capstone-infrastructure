'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const policy = require('./job-policy');
const {fixture} = require('./registry.test');
const {verifyApproval} = require('./adapters/approval');
const {bind} = require('./scan-binding');
const {validateRelease} = require('./validate-release');
const {validateAuthorization} = require('./deployment-gate');
const {sha256Bytes} = require('./adapters/contracts');
function suite() {
    let count = 0;
    const job = 'capstone-ci-release';
    policy.assertPublishContext({JOB_NAME:job, BUILD_NUMBER:'12',
        BUILD_URL:'https://jenkins.example/job/'+job+'/12/'});
    count++;
    for (const [name,url,build] of [
        ['capstone-ci-d33','https://ci/job/capstone-ci-d33/12/','12'],
        ['unknown','https://ci/job/unknown/12/','12'],
        [job,'https://ci/job/capstone-ci/12/','12'],
        [job,'https://ci/prefix/job/'+job+'/12/','12'],
        [job,'https://user:password@ci/job/'+job+'/12/','12'],
        [job,'https://ci/job/'+job+'/12/?publish=true','12'],
        [job,'https://ci/job/'+job+'/12/#fragment','12'],
        [job,'https://ci/job/'+job+'/012/','012']
    ]) {
        assert.throws(()=>policy.assertPublishContext({JOB_NAME:name,BUILD_URL:url,BUILD_NUMBER:build}),
            /INVALID_PUBLISH_CONTEXT/);
        count++;
    }
    const scanJob='capstone-ci-git-trigger-test';
    const scanUrl='https://ci.example/job/'+scanJob+'/12/';
    assert.equal(policy.validScanBuildUrl(scanUrl,scanJob,'12'),true);
    assert.equal(policy.allowed(scanJob),false);
    assert.equal(policy.validBuildUrl(scanUrl,scanJob,'12'),false);
    assert.throws(()=>policy.assertPublishContext({JOB_NAME:scanJob,BUILD_NUMBER:'12',BUILD_URL:scanUrl}),/INVALID_PUBLISH_CONTEXT/);
    assert.throws(()=>policy.imageTag('backend','a'.repeat(40),scanJob,'12'),/INVALID_IMAGE_TAG_CONTEXT/);
    for(const [url,name,build] of [
        ['https://ci.example/job/other/12/',scanJob,'12'],
        ['https://ci.example/job/'+scanJob+'/12/?x=1',scanJob,'12'],
        ['https://user:pass@ci.example/job/'+scanJob+'/12/',scanJob,'12'],
        ['https://ci.example/job/'+scanJob+'/012/',scanJob,'012'],
        ['https://ci.example/job/other/12/','other','12']
    ]) assert.equal(policy.validScanBuildUrl(url,name,build),false);
    count++;
    const f = fixture();
    const r = JSON.parse(f.artifacts.releaseBytes);
    const old = JSON.parse(f.artifacts.bindingBytes);
    r.jobName = job;
    r.buildUrl = 'https://ci.example/job/'+job+'/'+r.buildNumber+'/';
    for (const name of ['backend','frontend']) {
        r.images[name].tag = policy.imageTag(name, r.images[name].gitSha, job, r.buildNumber);
    }
    const bytes = Buffer.from(JSON.stringify(r));
    const summaries = {};
    for (const name of ['backend','frontend']) {
        summaries[name]={image:old.images[name].scannedImage,
            imageId:old.images[name].configDigest,reportDigest:old.images[name].reportDigest};
    }
    const manifests=f.evidence.manifests;
    const proof=bind(bytes,manifests,summaries,{JOB_NAME:job,BUILD_NUMBER:r.buildNumber,
        BUILD_URL:r.buildUrl,BACKEND_GIT_SHA:r.images.backend.gitSha,
        FRONTEND_GIT_SHA:r.images.frontend.gitSha});
    assert.equal(proof.jobName,job);
    assert.equal(proof.releaseSha256,sha256Bytes(bytes));
    const build={...f.artifacts.build,jobName:job,buildUrl:r.buildUrl};
    assert.equal(validateRelease(r,f.artifacts.envText,{...build,now:Date.now()}).jobName,job);
    count++;
    const expected={authorizationId:'AUTH-DEV-DEPLOY-JOB-TEST',jobName:job,buildNumber:r.buildNumber,
        infrastructureCommit:'a'.repeat(40),releaseSha256:sha256Bytes(bytes)};
    const now=Date.now();
    const authorization={...expected,schemaVersion:1,decision:'APPROVED',environment:'DEV',
        issuedAt:new Date(now-1000).toISOString(),expiresAt:new Date(now+60000).toISOString()};
    assert.equal(validateAuthorization(authorization,expected,now),true);
    const owner={...expected,lockToken:'d'.repeat(64)};
    const evidence={build,bindingSha256:'c'.repeat(64)};
    const approval={authorization,...evidence,scanReview:'VERIFIED'};
    const context={authorizationId:expected.authorizationId,buildNumber:r.buildNumber,releaseSha256:expected.releaseSha256};
    assert.equal(verifyApproval(context,evidence,owner,()=>({approval,owner,
        marker:{...owner,consumedAt:new Date(now).toISOString()}})).scanReview,'VERIFIED');
    count++;
    assert.throws(()=>verifyApproval(context,evidence,{...owner,jobName:'capstone-ci-d33'},
        ()=>({approval,owner,marker:{...owner,consumedAt:new Date(now).toISOString()}})),/AUTH_JOB_MISMATCH/);
    count++;
    const pipeline=fs.readFileSync(__dirname+'/../Jenkinsfile','utf8');
    const publish=pipeline.slice(pipeline.indexOf("stage('GHCR Image Push')"));
    assert.ok(publish.indexOf('node jenkins/scripts/job-policy.js') <
        publish.indexOf('withCredentials'));
    assert.ok(publish.indexOf('node jenkins/scripts/job-policy.js') <
        publish.indexOf('docker push'));
    count++;
    return count;
}
module.exports = suite;
if(require.main===module) console.log('Job policy tests:',suite());
