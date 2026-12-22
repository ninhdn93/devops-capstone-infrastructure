'use strict';
// Synthetic contract tests only. No network, Docker, approval issuer or apply.
const assert = require('node:assert/strict');
const {createHash} = require('node:crypto');
const {bind} = require('./scan-binding');
const {reviewProductionRelease,infrastructure} = require('./prod-release');
const {validateRelease} = require('./validate-release');
const {validateAuthorization} = require('./deployment-gate');
const jobs = require('./job-policy');
const hash = b => createHash('sha256').update(b).digest('hex');
const bytes = v => Buffer.from(JSON.stringify(v,null,2)+'\n');
const digest = v => 'sha256:'+hash(v);
let passed=0;
function test(name,fn){fn();passed++;console.log('PASS',name);}
function fixture(){
    const now=Date.UTC(2026,11,22,8,30);
    const context={JOB_NAME:'capstone-ci-release',BUILD_NUMBER:'7',BUILD_URL:'http://127.0.0.1:8085/job/capstone-ci-release/7/'};
    const release={schemaVersion:1,jobName:context.JOB_NAME,buildNumber:'7',buildUrl:context.BUILD_URL,
        createdAt:new Date(now-1000).toISOString(),images:{}};
    const manifests={},summaries={};
    for(const [i,name] of ['backend','frontend'].entries()){
        const gitSha=String(i+1).repeat(40), configDigest=digest(name);
        context[name.toUpperCase()+'_GIT_SHA']=gitSha;
        manifests[name]=bytes({schemaVersion:2,mediaType:'application/vnd.oci.image.manifest.v1+json',
            config:{digest:configDigest},layers:[{digest:digest('fixture-layer')}]});
        const d=digest(manifests[name]);
        release.images[name]={gitSha,tag:jobs.imageTag(name,gitSha,context.JOB_NAME,'7'),digest:d,
            reference:'ghcr.io/ninhdn93/capstone-'+name+'@'+d,configDigest,platform:'linux/amd64'};
        summaries[name]={image:'capstone-'+name+':'+gitSha,imageId:configDigest,reportDigest:digest('synthetic-report-'+name)};
    }
    const releaseBytes=bytes(release),bindingBytes=bytes(bind(releaseBytes,manifests,summaries,context));
    const expected={jobName:context.JOB_NAME,buildNumber:'7',buildUrl:context.BUILD_URL,buildStartedAt:now-60000,
        backendSha:context.BACKEND_GIT_SHA,frontendSha:context.FRONTEND_GIT_SHA,
        releaseSha256:hash(releaseBytes),bindingSha256:hash(bindingBytes)};
    return {now,release,releaseBytes,bindingBytes,manifests,expected};
}
const run=f=>reviewProductionRelease(f.releaseBytes,f.bindingBytes,f.manifests,f.expected,f.now);
const reject=(name,mutate,code)=>test(name,()=>{const f=fixture();mutate(f);assert.throws(()=>run(f),{message:code});});
test('Valid bound release yields PROD metadata review, never authorization',()=>{
    const r=run(fixture());assert.equal(r.environment,'PROD');assert.equal(r.namespace,'capstone-prod');
    assert.equal(r.deploymentAuthorized,false);assert.equal(r.deploymentEligibility,'BLOCKED');
    assert.ok(r.pendingRequirements.includes('TRUSTED_PROD_APPROVAL'));
    assert.ok(r.pendingRequirements.includes('PERSISTENT_PROD_LOCK'));
    assert.equal(r.infrastructure.nginx,infrastructure.nginx);
});
reject('Release bytes differ from trusted artifact hash',f=>{f.releaseBytes=Buffer.concat([f.releaseBytes,Buffer.from(' ')]);},'RELEASE_BYTES_MISMATCH');
reject('Binding bytes differ from trusted artifact hash',f=>{f.bindingBytes=Buffer.concat([f.bindingBytes,Buffer.from(' ')]);},'BINDING_BYTES_MISMATCH');
reject('Old release cannot be refreshed by changing review clock',f=>{f.now+=900001;},'RELEASE_TIMESTAMP_OUTSIDE_WINDOW');
reject('Future release timestamp rejected',f=>{f.release.createdAt=new Date(f.now+1).toISOString();f.releaseBytes=bytes(f.release);f.expected.releaseSha256=hash(f.releaseBytes);},'RELEASE_TIMESTAMP_OUTSIDE_WINDOW');
reject('Wrong independent source revision rejected',f=>{f.expected.backendSha='c'.repeat(40);},'CHECKOUT_REVISION_MISMATCH');
reject('Wrong independent build rejected',f=>{f.expected.buildNumber='8';f.expected.buildUrl='http://127.0.0.1:8085/job/capstone-ci-release/8/';},'RELEASE_BUILD_MISMATCH');
reject('Unreviewed job rejected',f=>{f.expected.jobName='capstone-ci-d33';},'INVALID_EXPECTED_BUILD');
reject('Registry manifest tampering rejected',f=>{f.manifests.backend=Buffer.concat([f.manifests.backend,Buffer.from(' ')]);},'RELEASE_MANIFEST_MISMATCH');
reject('Binding self-authorization rejected even with known bytes',f=>{const b=JSON.parse(f.bindingBytes);b.deploymentAuthorized=true;f.bindingBytes=bytes(b);f.expected.bindingSha256=hash(f.bindingBytes);},'SCAN_BINDING_MISMATCH');
reject('Application platform drift rejected',f=>{f.release.images.backend.platform='linux/arm64';f.releaseBytes=bytes(f.release);f.expected.releaseSha256=hash(f.releaseBytes);},'INVALID_PLATFORM');
reject('Extra release authorization field rejected',f=>{f.release.deploymentAuthorized=true;f.releaseBytes=bytes(f.release);f.expected.releaseSha256=hash(f.releaseBytes);},'INVALID_RELEASE_SCHEMA');
reject('Release timestamp without milliseconds rejected',f=>{f.release.createdAt='2026-12-22T08:29:59Z';f.releaseBytes=bytes(f.release);f.expected.releaseSha256=hash(f.releaseBytes);},'INVALID_RELEASE_TIMESTAMP');
reject('Unexpected third application rejected',f=>{f.release.images.nginx=f.release.images.backend;f.releaseBytes=bytes(f.release);f.expected.releaseSha256=hash(f.releaseBytes);},'APPLICATION_INVENTORY_MISMATCH');
test('Existing DEV validator still rejects new PROD infrastructure pins',()=>{
    const f=fixture();const e={...f.expected,now:f.now};delete e.releaseSha256;delete e.bindingSha256;
    const env='BACKEND_IMAGE='+f.release.images.backend.reference+'\nFRONTEND_IMAGE='+f.release.images.frontend.reference+
        '\nNGINX_IMAGE=ghcr.io/ninhdn93/capstone-nginx@'+infrastructure.nginx+
        '\nPOSTGRES_IMAGE=ghcr.io/ninhdn93/capstone-postgres@'+infrastructure.postgres+'\n';
    assert.throws(()=>validateRelease(f.release,env,e),{message:'INFRASTRUCTURE_BASELINE_DRIFT'});
});
test('Existing DEV authorization validator still rejects PROD environment',()=>{
    const f=fixture();const e={authorizationId:'AUTH-DEV-DEPLOY-SYNTHETIC',jobName:f.expected.jobName,
        buildNumber:'7',infrastructureCommit:'a'.repeat(40),releaseSha256:f.expected.releaseSha256};
    const auth={schemaVersion:1,...e,decision:'APPROVED',environment:'PROD',
        issuedAt:new Date(f.now-1000).toISOString(),expiresAt:new Date(f.now+60000).toISOString()};
    assert.throws(()=>validateAuthorization(auth,e,f.now),{message:'AUTH_ENVIRONMENT_MISMATCH'});
});
console.log('PROD_RELEASE_TESTS='+passed+'/16 (synthetic; no deployment)');
