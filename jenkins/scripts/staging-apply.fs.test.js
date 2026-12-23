'use strict';
// Real protected fixture leases; ALL Docker/Kubernetes/SQL/HTTP transports mocked.
const fs=require('node:fs');
const assert=require('node:assert/strict');
const {fixture}=require('./staging-apply.fixture');
const {acquireStagingLease}=require('./staging-control');
const {createStagingApplyAdapter}=require('./adapters/staging-apply');
const now=JSON.parse(fs.readFileSync('/run/capstone/staging-approvals/FIXTURE_TIME.json')).now;
const good=fixture(now,'AUTH-STAGING-DEPLOY-APPLY-PASS');
assert.equal(good.context.clusterUID,'11111111-1111-1111-1111-111111111111');
let applied=false,cacheChecks=0,dryRuns=0,applies=0,rollouts=0,calls=0;
let manifest;
const run=(cmd,args,options)=>{
    calls++;assert.equal(cmd,'docker');assert.equal(options.shell,false);
    assert.deepEqual(args.slice(0,2),['--host','unix:///var/run/docker.sock']);
    assert.ok(!args.some(a=>['delete','patch','create','pull','restart'].includes(a)));
    let stdout='';
    if(args.includes('psql'))stdout=applied?'0|d41d8cd98f00b204e9800998ecf8427e':'NO_TODOS_TABLE';
    else if(args.includes('crictl')){
        cacheChecks++;const image=args.at(-1),name=image.includes('capstone-backend')?'backend':image.includes('capstone-frontend')?'frontend':'nginx';
        stdout=JSON.stringify({status:{id:name==='nginx'?'sha256:8620be11ab036abe5545e039eaba8655e43f9cf7d9a33544d20a0c9e2157353f':good.release.images[name].configDigest}});
    }else if(args.includes('ctr')){
        const digest=args.at(-1),name=digest===good.release.images.backend.digest?'backend':digest===good.release.images.frontend.digest?'frontend':'nginx';
        stdout=JSON.stringify({config:{digest:name==='nginx'?'sha256:8620be11ab036abe5545e039eaba8655e43f9cf7d9a33544d20a0c9e2157353f':good.release.images[name].configDigest}});
    }else if(args.includes('apply')){
        manifest=JSON.parse(options.input);assert.equal(manifest.items.length,7);assert.ok(!manifest.items.some(o=>o.kind==='Namespace'));
        if(args.includes('--dry-run=server'))dryRuns++;else{applied=true;applies++;}
    }else if(args.includes('rollout'))rollouts++;
    else if(args.includes('deployments'))stdout=JSON.stringify({items:manifest.items.filter(o=>o.kind==='Deployment').map(o=>({...o,
        metadata:{...o.metadata,generation:1},status:{observedGeneration:1,updatedReplicas:1,readyReplicas:1,availableReplicas:1}}))});
    else if(args.includes('pods'))stdout=JSON.stringify({items:manifest.items.filter(o=>o.kind==='Deployment').map(o=>({
        metadata:{name:o.metadata.name+'-fixture',namespace:'capstone-staging',labels:{app:o.metadata.name}},
        spec:{nodeName:'devops-cluster-worker',containers:[{image:o.spec.template.spec.containers[0].image}]},
        status:{phase:'Running',containerStatuses:[{ready:true,imageID:o.spec.template.spec.containers[0].image}]}}))});
    else if(args.includes('service'))stdout=JSON.stringify({spec:{type:'ClusterIP',clusterIP:'10.96.9.1'}});
    else if(args.includes('curl'))stdout=args.at(-1).endsWith('/ready')?'\u007b"status":"ready","database":"connected"}':'[]';
    else throw Error('UNEXPECTED_TEST_COMMAND');
    return {status:0,signal:null,stdout,stderr:''};
};
const observe=()=>({environment:'STAGING',namespace:'capstone-staging',clusterUID:good.context.clusterUID,namespaceUID:good.context.namespaceUID,
    database:{containerId:good.context.databaseContainerId,image:good.context.databaseImage,healthy:true}});
const lease=acquireStagingLease(good.context);
const result=createStagingApplyAdapter({run,observe}).apply(lease,good.bundle);
assert.equal(result.status,'PASS');assert.equal(result.receipt.schemaBootstrapped,true);assert.equal(result.automaticRollback,false);
assert.equal(result.receipt.runtimeImages.length,3);
assert.equal(cacheChecks,9);assert.equal(dryRuns,1);assert.equal(applies,1);assert.equal(rollouts,3);
assert.ok(fs.existsSync('/var/lib/capstone/staging-deployment-state/completed/'+good.context.authorizationId+'/result.json'));
console.log('PASS Mocked apply workflow with real mounted lease, nine image checks, seven resources, three rollouts, API/data verification and archived receipt');
const bad=fixture(now,'AUTH-STAGING-DEPLOY-APPLY-TAMPER');
const badLease=acquireStagingLease(bad.context),before=calls;
bad.bundle.releaseBytes=Buffer.concat([bad.bundle.releaseBytes,Buffer.from(' ')]);
const rejected=createStagingApplyAdapter({run,observe}).apply(badLease,bad.bundle);
assert.equal(rejected.status,'BLOCKED');assert.equal(rejected.code,'RELEASE_BYTES_MISMATCH');assert.equal(rejected.applyAttempted,false);
assert.equal(calls,before);assert.ok(fs.existsSync('/var/lib/capstone/staging-deployment-state/staging.lock/owner.json'));
console.log('PASS Tampered release rejected before transport; failed attempt lock retained');
console.log('STAGING_APPLY_FILESYSTEM_WORKFLOWS=2/2 (mocked transports; no real deployment)');
