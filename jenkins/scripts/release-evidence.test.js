'use strict';
const assert=require('node:assert/strict');
const {createHash}=require('node:crypto');
const {fixture}=require('./prod-apply.fixture');
const {bind}=require('./scan-binding');
const {reviewReleaseEvidence}=require('./release-evidence');
const sha=b=>createHash('sha256').update(b).digest('hex');
const now=Date.parse('2026-12-23T16:00:00.000Z');
let passed=0;
function test(name,fn){fn();passed++;console.log('PASS',name);}
function f(){
    const x=fixture(now,'AUTH-PROD-DEPLOY-SYNTHETIC'),b=x.bundle,reports={},summaries={};
    for(const service of ['backend','frontend']){
        const image='capstone-'+service+':'+x.release.images[service].gitSha;
        reports[service]=Buffer.from(JSON.stringify({SchemaVersion:2,ArtifactType:'container_image',ArtifactName:image,
            Metadata:{ImageID:x.release.images[service].configDigest},Results:[{Target:'synthetic-only',Vulnerabilities:[]}]})+'\n');
        summaries[service]={image,imageId:x.release.images[service].configDigest,reportDigest:'sha256:'+sha(reports[service])};
    }
    const env={JOB_NAME:b.expected.jobName,BUILD_NUMBER:b.expected.buildNumber,BUILD_URL:b.expected.buildUrl,
        BACKEND_GIT_SHA:b.expected.backendSha,FRONTEND_GIT_SHA:b.expected.frontendSha};
    b.bindingBytes=Buffer.from(JSON.stringify(bind(b.releaseBytes,b.manifests,summaries,env),null,2)+'\n');
    b.expected.bindingSha256=sha(b.bindingBytes);
    return {b,reports,review:()=>reviewReleaseEvidence(b.releaseBytes,b.bindingBytes,b.manifests,reports,b.expected,now)};
}
test('Exact publisher bytes and both raw reports verify without granting authority',()=>{const x=f(),r=x.review();assert.equal(r.rawScanBytesVerified,true);assert.equal(r.deploymentAuthorized,false);assert.equal(r.registryAuthenticationVerified,false);assert.equal(r.rawScans.backend.findings,0);});
test('Raw report substitution rejected',()=>{const x=f();x.reports.backend=Buffer.concat([x.reports.backend,Buffer.from(' ')]);assert.throws(x.review,{message:'ARCHIVED_SCAN_DIGEST_MISMATCH'});});
test('Cross-service report substitution rejected',()=>{const x=f();x.reports.backend=x.reports.frontend;assert.throws(x.review,{message:'ARCHIVED_SCAN_DIGEST_MISMATCH'});});
test('Missing report rejected',()=>{const x=f();delete x.reports.frontend;assert.throws(x.review,{message:'RAW_SCAN_INVENTORY_MISMATCH'});});
test('Publisher expectation mismatch cannot be repaired from candidate bytes',()=>{const x=f();x.b.expected.releaseSha256='0'.repeat(64);assert.throws(x.review,{message:'RELEASE_BYTES_MISMATCH'});});
console.log('RELEASE_EVIDENCE_TESTS='+passed+'/5 (synthetic; no registry or deployment)');
