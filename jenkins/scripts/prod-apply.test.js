'use strict';
// Must reject forged capabilities before any command or database access.
const assert=require('node:assert/strict');
const {createProdApplyAdapter}=require('./adapters/prod-apply');
let calls=0;
const adapter=createProdApplyAdapter({run:()=>{calls++;throw Error('UNEXPECTED_COMMAND');},observe:()=>{calls++;throw Error('UNEXPECTED_OBSERVER');}});
for(const lease of [undefined,{}, {approved:true,assertCurrent:()=>({environment:'PROD'})}]){
    const r=adapter.apply(lease,{});
    assert.equal(r.status,'BLOCKED');assert.equal(r.code,'MOUNTED_PROD_LEASE_REQUIRED');assert.equal(r.applyAttempted,false);
}
assert.equal(calls,0);
console.log('PROD_APPLY_CAPABILITY_TEST=PASS (no transport calls)');
