'use strict';
// Disposable synthetic volumes only. Never run against the live control plane.
const fs=require('node:fs');
const assert=require('node:assert/strict');
const {acquireProdLease,assertProdLease}=require('./prod-control');
const state='/var/lib/capstone/prod-deployment-state';
const a=JSON.parse(fs.readFileSync('/run/capstone/prod-approvals/AUTH-PROD-DEPLOY-FIXTURE-A.json'));
const b=JSON.parse(fs.readFileSync('/run/capstone/prod-approvals/AUTH-PROD-DEPLOY-FIXTURE-B.json'));
assert.equal(a.context.clusterUID,'11111111-1111-1111-1111-111111111111');
let passed=0;
function test(name,fn){fn();passed++;console.log('PASS',name);}
let lease;
test('Read-only root-owned approval cannot be overwritten by executor',()=>{
    assert.throws(()=>fs.writeFileSync('/run/capstone/prod-approvals/AUTH-PROD-DEPLOY-FIXTURE-A.json','{}'),e=>['EROFS','EACCES'].includes(e.code));
});
test('Acquire actual persistent mounted lease and consume once',()=>{
    lease=acquireProdLease(a.context);assert.deepEqual(assertProdLease(lease),a.context);
    assert.ok(fs.existsSync(state+'/prod.lock/owner.json'));assert.ok(fs.existsSync(state+'/consumed/'+a.context.authorizationId+'.json'));
});
test('Concurrent acquisition fails closed',()=>{assert.throws(()=>acquireProdLease(b.context),{message:'PROD_LOCK_HELD'});});
test('Missing verification receipt retains lock',()=>{assert.throws(()=>lease.complete(true),{message:'PROD_VERIFICATION_RECEIPT_REQUIRED'});assert.ok(fs.existsSync(state+'/prod.lock/owner.json'));});
test('Successful completion archives owner/result without deletion',()=>{
    const r=lease.complete('a'.repeat(64));assert.equal(r.historyRetained,true);assert.equal(r.lockHeld,false);
    assert.ok(fs.existsSync(state+'/completed/'+a.context.authorizationId+'/owner.json'));
    assert.ok(fs.existsSync(state+'/completed/'+a.context.authorizationId+'/result.json'));
    assert.ok(fs.existsSync(state+'/consumed/'+a.context.authorizationId+'.json'));
});
test('Closed lease cannot be reused',()=>{assert.throws(()=>assertProdLease(lease),{message:'PROD_LEASE_CLOSED'});});
test('Approval replay rejected and failed attempt lock retained',()=>{
    assert.throws(()=>acquireProdLease(a.context),{message:'PROD_APPROVAL_ALREADY_CONSUMED'});
    assert.ok(fs.existsSync(state+'/prod.lock/owner.json'));
});
console.log('PROD_CONTROL_FILESYSTEM_TESTS='+passed+'/7 (disposable fixtures; no deployment; no deletion)');
