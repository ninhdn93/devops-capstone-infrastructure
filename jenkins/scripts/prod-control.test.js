'use strict';
// Pure synthetic validation tests. No approval issuance or live filesystem access.
const assert=require('node:assert/strict');
const {validateProdApproval,assertProdLease}=require('./prod-control');
let passed=0;
function fixture(){
    const now=Date.now(),context={authorizationId:'AUTH-PROD-DEPLOY-FIXTURE-A',jobName:'capstone-ci-release',buildNumber:'900',
        infrastructureCommit:'1'.repeat(40),releaseSha256:'2'.repeat(64),bindingSha256:'3'.repeat(64),manifestSha256:'4'.repeat(64),
        clusterUID:'11111111-1111-1111-1111-111111111111',namespaceUID:'22222222-2222-2222-2222-222222222222',
        databaseContainerId:'5'.repeat(64),databaseImage:'sha256:'+'6'.repeat(64),databaseFingerprint:'0|'+'7'.repeat(32),
        backupSha256:'8'.repeat(64),stagingEvidenceSha256:'9'.repeat(64)};
    const document={schemaVersion:1,environment:'PROD',decision:'APPROVED',issuedAt:new Date(now-1000).toISOString(),
        expiresAt:new Date(now+60000).toISOString(),context:structuredClone(context),
        reviews:{registry:'VERIFIED',rawScan:'VERIFIED',infrastructure:'VERIFIED',staging:'VERIFIED',backupRestore:'VERIFIED'}};
    return {now,context,document};
}
function test(name,fn){fn();passed++;console.log('PASS',name);}
function reject(name,change,code){test(name,()=>{const f=fixture();change(f);assert.throws(()=>validateProdApproval(f.document,f.context,f.now),{message:code});});}
test('Exact PROD approval validates metadata, not an apply capability',()=>{const f=fixture();assert.deepEqual(validateProdApproval(f.document,f.context,f.now),f.context);});
reject('DEV authorization cannot be reused',f=>{f.document.environment='DEV';},'PROD_APPROVAL_DENIED');
reject('Denied production decision rejected',f=>{f.document.decision='DENIED';},'PROD_APPROVAL_DENIED');
reject('Unknown approval field rejected',f=>{f.document.allowDeploy=true;},'INVALID_PROD_APPROVAL_SCHEMA');
reject('Wrong release bytes binding rejected',f=>{f.document.context.releaseSha256='a'.repeat(64);},'PROD_APPROVAL_CONTEXT_MISMATCH');
reject('Wrong candidate manifest rejected',f=>{f.document.context.manifestSha256='a'.repeat(64);},'PROD_APPROVAL_CONTEXT_MISMATCH');
reject('Wrong cluster rejected',f=>{f.document.context.clusterUID='33333333-3333-3333-3333-333333333333';},'PROD_APPROVAL_CONTEXT_MISMATCH');
reject('Wrong DB instance rejected',f=>{f.document.context.databaseContainerId='a'.repeat(64);},'PROD_APPROVAL_CONTEXT_MISMATCH');
reject('Different DB data state rejected',f=>{f.document.context.databaseFingerprint='1|'+'7'.repeat(32);},'PROD_APPROVAL_CONTEXT_MISMATCH');
reject('Wrong backup binding rejected',f=>{f.document.context.backupSha256='a'.repeat(64);},'PROD_APPROVAL_CONTEXT_MISMATCH');
reject('Wrong staging evidence rejected',f=>{f.document.context.stagingEvidenceSha256='a'.repeat(64);},'PROD_APPROVAL_CONTEXT_MISMATCH');
reject('Expired approval rejected',f=>{f.document.expiresAt=new Date(f.now).toISOString();},'PROD_APPROVAL_EXPIRED');
reject('Future approval rejected',f=>{f.document.issuedAt=new Date(f.now+1).toISOString();},'PROD_APPROVAL_EXPIRED');
reject('TTL above15 minutes rejected',f=>{f.document.expiresAt=new Date(f.now+900000).toISOString();},'PROD_APPROVAL_EXPIRED');
reject('Unreviewed scan rejected',f=>{f.document.reviews.rawScan='PENDING';},'PROD_REVIEW_REQUIRED');
reject('Unverified staging rejected',f=>{f.document.reviews.staging='PENDING';},'PROD_REVIEW_REQUIRED');
reject('Unverified restore rejected',f=>{f.document.reviews.backupRestore='PENDING';},'PROD_REVIEW_REQUIRED');
reject('DEV approval ID rejected',f=>{f.context.authorizationId='AUTH-DEV-DEPLOY-FIXTURE';},'INVALID_PROD_APPROVAL_ID');
reject('Untrusted job rejected',f=>{f.context.jobName='capstone-ci-d33';},'INVALID_PROD_BUILD');
test('A workspace object cannot manufacture a mounted lease',()=>{assert.throws(()=>assertProdLease({assertCurrent:()=>fixture().context}),{message:'MOUNTED_PROD_LEASE_REQUIRED'});});
console.log('PROD_CONTROL_TESTS='+passed+'/20 (synthetic; no deployment)');
