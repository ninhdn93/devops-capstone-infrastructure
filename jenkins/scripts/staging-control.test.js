'use strict';
const assert=require('node:assert/strict');
const {validateStagingApproval,assertStagingLease}=require('./staging-control');
const {createStagingApplyAdapter}=require('./adapters/staging-apply');
const {fixture}=require('./staging-apply.fixture');
const now=Date.parse('2026-12-23T06:00:00.000Z');
let passed=0;
function test(name,fn){fn();passed++;console.log('PASS',name);}
function reject(name,change,code){test(name,()=>{const f=fixture(now,'AUTH-STAGING-DEPLOY-FIXTURE');change(f);assert.throws(()=>validateStagingApproval(f.document,f.context,now),{message:code});});}
test('Separate staging approval validates exact context',()=>{const f=fixture(now,'AUTH-STAGING-DEPLOY-FIXTURE');assert.deepEqual(validateStagingApproval(f.document,f.context,now),f.context);});
reject('PROD approval decision rejected',f=>{f.document.environment='PROD';},'STAGING_APPROVAL_DENIED');
reject('PROD authorization ID rejected',f=>{f.context.authorizationId='AUTH-PROD-DEPLOY-FIXTURE';},'INVALID_STAGING_APPROVAL_ID');
reject('Expired staging approval rejected',f=>{f.document.expiresAt=new Date(now).toISOString();},'STAGING_APPROVAL_EXPIRED');
reject('Unreviewed registry rejected',f=>{f.document.reviews.registry='PENDING';},'STAGING_REVIEW_REQUIRED');
reject('Unverified restore rejected',f=>{f.document.reviews.backupRestore='PENDING';},'STAGING_REVIEW_REQUIRED');
reject('Changed manifest rejected',f=>{f.document.context={...f.context,manifestSha256:'a'.repeat(64)};},'STAGING_APPROVAL_CONTEXT_MISMATCH');
test('Forged staging lease rejected before transport',()=>{
    let calls=0;const a=createStagingApplyAdapter({run:()=>{calls++;},observe:()=>{calls++;}});
    const r=a.apply({assertCurrent:()=>({})},{});assert.equal(r.code,'MOUNTED_STAGING_LEASE_REQUIRED');
    assert.equal(r.applyAttempted,false);assert.equal(calls,0);
    assert.throws(()=>assertStagingLease({}),{message:'MOUNTED_STAGING_LEASE_REQUIRED'});
});
console.log('STAGING_CONTROL_TESTS='+passed+'/8 (synthetic; no deployment)');
