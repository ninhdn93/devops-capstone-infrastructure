'use strict';
// Synthetic transport/manifest safety tests; not a live deployment test.
const assert=require('node:assert/strict');
const {createReadOnlyKindObserver,planApplicationManifest}=require('./adapters/prod-kind');
const {infrastructure}=require('./prod-release');
let passed=0;
function test(name,fn){fn();passed++;console.log('PASS',name);}
function fixture(){
    const id='a'.repeat(64),ip='172.20.0.5';
    const data={cluster:{metadata:{uid:'5729b5cd-37a0-42f4-8c6b-1db11df2afe3'}},
        namespace:{metadata:{name:'capstone-prod',uid:'584a98f9-fb6e-4941-8945-a5891b762dce',labels:{'pod-security.kubernetes.io/enforce':'restricted'}}},
        deployments:{items:[]},pods:{items:[{metadata:{name:'probe'},spec:{containers:[{env:[{value:'PRIVATE_TEST_VALUE'}]}]},status:{phase:'Succeeded'}}]},
        service:{metadata:{namespace:'capstone-prod'},spec:{type:'ClusterIP',ports:[{port:5432}]}},
        endpoint:{metadata:{namespace:'capstone-prod',labels:{'kubernetes.io/service-name':'prod-database'},annotations:{'capstone.database-container-id':id,'capstone.database-image':infrastructure.postgres}},
            addressType:'IPv4',ports:[{port:5432}],endpoints:[{addresses:[ip],conditions:{ready:true}}]},
        db:[{Id:id,Image:infrastructure.postgres,Config:{Env:['PASSWORD=PRIVATE_TEST_VALUE']},State:{Health:{Status:'healthy'},OOMKilled:false},NetworkSettings:{Ports:{'5432/tcp':null},Networks:{kind:{IPAddress:ip}}}}]};
    const calls=[];
    const run=(cmd,args,options)=>{
        assert.equal(cmd,'docker');assert.equal(options.shell,false);assert.equal(options.timeout,15000);
        assert.deepEqual(args.slice(0,2),['--host','unix:///var/run/docker.sock']);
        assert.ok(!args.some(a=>['apply','patch','create','delete','scale','rollout','logs'].includes(a)));
        calls.push(args);
        let stdout;
        if(args[2]==='info')stdout='252d5696-645c-4659-856d-8e42b4e849b4';
        else if(args[2]==='inspect'){assert.equal(args[3],'capstone-prod-db-postgres-1');stdout=JSON.stringify(data.db);}
        else{
            assert.deepEqual(args.slice(2,6),['exec','devops-cluster-control-plane','/usr/bin/kubectl','--kubeconfig=/etc/kubernetes/admin.conf']);
            const at=args.indexOf('get'),resource=args[at+1];
            const key=resource==='namespace'?(args[at+2]==='kube-system'?'cluster':'namespace'):
                ({deployments:'deployments',pods:'pods',service:'service',endpointslice:'endpoint'})[resource];
            assert.ok(key);stdout=JSON.stringify(data[key]);
        }
        return {status:0,signal:null,stdout,stderr:''};
    };
    return {data,calls,run};
}
test('Real command set is read-only and summary omits private fields',()=>{
    const f=fixture(),r=createReadOnlyKindObserver(f.run).observe();
    assert.equal(r.deploymentAuthorized,false);assert.equal(r.deploymentEligibility,'BLOCKED');
    assert.equal(r.database.healthy,true);assert.equal(r.pods[0].phase,'Succeeded');
    assert.ok(!JSON.stringify(r).includes('PRIVATE_TEST_VALUE'));assert.equal(f.calls.length,8);
});
function rejectObservation(name,mutate,code){test(name,()=>{const f=fixture();mutate(f.data);assert.throws(()=>createReadOnlyKindObserver(f.run).observe(),{message:code});});}
rejectObservation('Wrong cluster UID fails before reading DB',d=>{d.cluster.metadata.uid='other';},'PROD_CLUSTER_NAMESPACE_MISMATCH');
rejectObservation('Wrong namespace UID rejected',d=>{d.namespace.metadata.uid='other';},'PROD_CLUSTER_NAMESPACE_MISMATCH');
rejectObservation('Relaxed namespace policy rejected',d=>{d.namespace.metadata.labels['pod-security.kubernetes.io/enforce']='privileged';},'PROD_NAMESPACE_NOT_RESTRICTED');
rejectObservation('Wrong DB image rejected',d=>{d.db[0].Image='sha256:'+'b'.repeat(64);},'PROD_DATABASE_NOT_READY');
rejectObservation('Published DB port rejected',d=>{d.db[0].NetworkSettings.Ports['5432/tcp']=[{HostPort:'5432'}];},'PROD_DATABASE_PORT_EXPOSED');
rejectObservation('Stale endpoint address rejected',d=>{d.endpoint.endpoints[0].addresses[0]='172.20.0.9';},'PROD_DATABASE_ENDPOINT_MISMATCH');
rejectObservation('Different DB owner annotation rejected',d=>{d.endpoint.metadata.annotations['capstone.database-container-id']='b'.repeat(64);},'PROD_DATABASE_ENDPOINT_MISMATCH');
test('Raw transport stderr never leaks from failed observation',()=>{
    const run=()=>({status:1,signal:null,stdout:'',stderr:'PRIVATE_TEST_VALUE'});
    assert.throws(()=>createReadOnlyKindObserver(run).observe(),{message:'KIND_READ_FAILED'});
});
function template(){
    const ns='capstone-prod';const items=[{apiVersion:'v1',kind:'Namespace',metadata:{name:ns}},
        {apiVersion:'v1',kind:'ConfigMap',metadata:{name:'nginx-prod',namespace:ns},data:{'default.conf':'synthetic'}}];
    for(const name of ['backend','frontend','nginx']){
        items.push({apiVersion:'apps/v1',kind:'Deployment',metadata:{name,namespace:ns},spec:{replicas:1,template:{spec:{automountServiceAccountToken:false,
            securityContext:{runAsNonRoot:true,runAsUser:1000},volumes:[{name:'tmp',emptyDir:{}}],containers:[{name,image:'placeholder',securityContext:{readOnlyRootFilesystem:true,allowPrivilegeEscalation:false,capabilities:{drop:['ALL']}}}]}}}});
        items.push({apiVersion:'v1',kind:'Service',metadata:{name,namespace:ns},spec:{type:'ClusterIP',ports:[{port:8080,targetPort:'http'}]}});
    }
    return {apiVersion:'v1',kind:'List',items};
}
const review={environment:'PROD',namespace:'capstone-prod',releaseMetadataVerified:true,scanBindingConsistencyVerified:true,
    releaseSha256:'c'.repeat(64),applications:{backend:'ghcr.io/ninhdn93/capstone-backend@sha256:'+'a'.repeat(64),frontend:'ghcr.io/ninhdn93/capstone-frontend@sha256:'+'b'.repeat(64)}};
const plan=t=>planApplicationManifest(Buffer.from(JSON.stringify(t)),review);
test('Plan renders seven app objects, preserves namespace and cannot apply',()=>{
    const r=plan(template()),body=JSON.parse(r.manifestBytes);assert.equal(r.applyAvailable,false);assert.equal(r.deploymentAuthorized,false);
    assert.equal(body.items.length,7);assert.ok(body.items.every(o=>o.kind!=='Namespace'));
    assert.equal(body.items.find(o=>o.kind==='Deployment'&&o.metadata.name==='backend').spec.template.spec.containers[0].image,review.applications.backend);
    assert.ok(body.items.filter(o=>o.kind==='Deployment').every(o=>o.spec.template.spec.containers[0].imagePullPolicy==='Never'));
});
test('Cross-namespace template rejected',()=>{const t=template();t.items[1].metadata.namespace='default';assert.throws(()=>plan(t),{message:'CROSS_NAMESPACE_RESOURCE'});});
test('Unexpected cluster resource rejected',()=>{const t=template();t.items[1].kind='ClusterRole';assert.throws(()=>plan(t),{message:'UNEXPECTED_PROD_RESOURCE'});});
test('Host filesystem mount rejected',()=>{const t=template();t.items[2].spec.template.spec.volumes=[{name:'host',hostPath:{path:'/'}}];assert.throws(()=>plan(t),{message:'UNSAFE_PROD_VOLUME'});});
test('NodePort exposure rejected',()=>{const t=template();t.items[3].spec.type='NodePort';assert.throws(()=>plan(t),{message:'PUBLIC_SERVICE_NOT_ALLOWED'});});
test('Elevated workload rejected',()=>{const t=template();t.items[2].spec.template.spec.containers[0].securityContext.allowPrivilegeEscalation=true;assert.throws(()=>plan(t),{message:'UNSAFE_PROD_CONTAINER'});});
test('Mutable release reference rejected',()=>{const changed=structuredClone(review);changed.applications.backend='ghcr.io/ninhdn93/capstone-backend:latest';assert.throws(()=>planApplicationManifest(Buffer.from(JSON.stringify(template())),changed),{message:'INVALID_PROD_APPLICATION_REFERENCE'});});
console.log('PROD_KIND_TESTS='+passed+'/16 (synthetic; no deployment)');
