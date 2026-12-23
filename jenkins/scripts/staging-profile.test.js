'use strict';
const assert=require('node:assert/strict');
const {fixture}=require('./prod-apply.fixture');
const {profile,planStagingRelease}=require('./staging-profile');
const now=Date.parse('2026-12-23T06:00:00.000Z');
let passed=0;
function test(name,fn){fn();passed++;console.log('PASS',name);}
function bundle(){
    const b=fixture(now,'AUTH-PROD-DEPLOY-FIXTURE').bundle,t=JSON.parse(b.templateBytes);
    const backend=t.items.find(o=>o.kind==='Deployment'&&o.metadata.name==='backend').spec.template.spec.containers[0];
    backend.env=['DATABASE_HOST','DATABASE_PORT','DATABASE_NAME','DATABASE_USER','DATABASE_PASSWORD'].map(key=>
        ({name:key,valueFrom:{secretKeyRef:{name:'capstone-prod-database',key}}}));
    b.templateBytes=Buffer.from(JSON.stringify(t));return b;
}
function mutate(fn){const b=bundle(),t=JSON.parse(b.templateBytes);fn(t);b.templateBytes=Buffer.from(JSON.stringify(t));return b;}
test('Fresh release plans seven STAGING resources without authority',()=>{
    const b=bundle(),before=Buffer.from(b.templateBytes),p=planStagingRelease(b,now),m=JSON.parse(p.manifestBytes);
    assert.equal(p.resourceCount,7);assert.equal(p.namespace,profile.namespace);assert.equal(p.namespaceUID,profile.namespaceUID);
    assert.equal(p.deploymentAuthorized,false);assert.equal(p.applyAvailable,false);
    assert.deepEqual(b.templateBytes,before);assert.ok(m.items.every(o=>o.metadata.namespace==='capstone-staging'));
    assert.ok(!p.manifestBytes.includes('capstone-prod'));
    for(const d of m.items.filter(o=>o.kind==='Deployment')){
        assert.equal(d.spec.replicas,1);assert.equal(d.spec.template.spec.containers[0].imagePullPolicy,'Never');
    }
    const backend=m.items.find(o=>o.kind==='Deployment'&&o.metadata.name==='backend');
    assert.ok(backend.spec.template.spec.containers[0].env.every(e=>e.valueFrom.secretKeyRef.name==='capstone-staging-database'));
});
test('Expired releases cannot become staging candidates',()=>assert.throws(()=>planStagingRelease(bundle(),now+900001),{message:'RELEASE_TIMESTAMP_OUTSIDE_WINDOW'}));
test('A PROD approval cannot be passed as a staging bundle',()=>assert.throws(()=>planStagingRelease(fixture(now,'AUTH-PROD-DEPLOY-FIXTURE').document,now),{message:'INVALID_STAGING_BUNDLE'}));
test('Missing database env rejected',()=>assert.throws(()=>planStagingRelease(fixture(now,'AUTH-PROD-DEPLOY-FIXTURE').bundle,now),{message:'STAGING_DATABASE_ENV_INCOMPLETE'}));
test('Unknown secret rejected',()=>assert.throws(()=>planStagingRelease(mutate(t=>{t.items.find(o=>o.kind==='Deployment'&&o.metadata.name==='backend').spec.template.spec.containers[0].env[0].valueFrom.secretKeyRef.name='foreign';}),now),{message:'STAGING_DATABASE_REFERENCE_MISMATCH'}));
test('Inline database password rejected',()=>assert.throws(()=>planStagingRelease(mutate(t=>{t.items.find(o=>o.kind==='Deployment'&&o.metadata.name==='backend').spec.template.spec.containers[0].env[0]={name:'DATABASE_HOST',value:'prod-database'};}),now),{message:'STAGING_INLINE_DATABASE_NOT_ALLOWED'}));
test('Bulk env references rejected',()=>assert.throws(()=>planStagingRelease(mutate(t=>{t.items.find(o=>o.kind==='Deployment').spec.template.spec.containers[0].envFrom=[{secretRef:{name:'foreign'}}];}),now),{message:'STAGING_ENVFROM_NOT_ALLOWED'}));
test('Unexpected foreign namespace rejected by existing safety gate',()=>assert.throws(()=>planStagingRelease(mutate(t=>{t.items[1].metadata.namespace='capstone-dev';}),now),{message:'CROSS_NAMESPACE_RESOURCE'}));
console.log('STAGING_PROFILE_TESTS='+passed+'/8 (synthetic; no deployment)');
