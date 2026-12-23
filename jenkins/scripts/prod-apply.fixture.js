'use strict';
// Synthetic fixtures only: UUIDs deliberately differ from the actual Kind cluster.
const {createHash}=require('node:crypto');
const {bind}=require('./scan-binding');
const {reviewProductionRelease}=require('./prod-release');
const {planApplicationManifest}=require('./adapters/prod-kind');
const jobs=require('./job-policy');
const hash=b=>createHash('sha256').update(b).digest('hex');
const bytes=v=>Buffer.from(JSON.stringify(v,null,2)+'\n');
function fixture(now,id){
    const env={JOB_NAME:'capstone-ci-release',BUILD_NUMBER:'900',BUILD_URL:'http://127.0.0.1:8085/job/capstone-ci-release/900/'};
    const release={schemaVersion:1,jobName:env.JOB_NAME,buildNumber:env.BUILD_NUMBER,buildUrl:env.BUILD_URL,createdAt:new Date(now-1000).toISOString(),images:{}};
    const manifests={},summaries={};
    for(const [i,name]of ['backend','frontend'].entries()){
        const gitSha=String(i+1).repeat(40),configDigest='sha256:'+hash(name);
        env[name.toUpperCase()+'_GIT_SHA']=gitSha;
        manifests[name]=bytes({schemaVersion:2,mediaType:'application/vnd.oci.image.manifest.v1+json',config:{digest:configDigest},layers:[{digest:'sha256:'+hash('fixture-layer')}]});
        const digest='sha256:'+hash(manifests[name]);
        release.images[name]={gitSha,tag:jobs.imageTag(name,gitSha,env.JOB_NAME,env.BUILD_NUMBER),digest,
            reference:'ghcr.io/ninhdn93/capstone-'+name+'@'+digest,configDigest,platform:'linux/amd64'};
        summaries[name]={image:'capstone-'+name+':'+gitSha,imageId:configDigest,reportDigest:'sha256:'+hash('synthetic-report-'+name)};
    }
    const releaseBytes=bytes(release),bindingBytes=bytes(bind(releaseBytes,manifests,summaries,env));
    const expected={jobName:env.JOB_NAME,buildNumber:env.BUILD_NUMBER,buildUrl:env.BUILD_URL,buildStartedAt:now-60000,
        backendSha:env.BACKEND_GIT_SHA,frontendSha:env.FRONTEND_GIT_SHA,releaseSha256:hash(releaseBytes),bindingSha256:hash(bindingBytes)};
    const ns='capstone-prod',items=[{apiVersion:'v1',kind:'Namespace',metadata:{name:ns}},
        {apiVersion:'v1',kind:'ConfigMap',metadata:{name:'nginx-prod',namespace:ns},data:{'default.conf':'synthetic'}}];
    for(const name of ['backend','frontend','nginx']){
        items.push({apiVersion:'apps/v1',kind:'Deployment',metadata:{name,namespace:ns},spec:{replicas:1,template:{spec:{automountServiceAccountToken:false,
            securityContext:{runAsNonRoot:true,runAsUser:1000},volumes:[{name:'tmp',emptyDir:{}}],containers:[{name,image:'placeholder',securityContext:{readOnlyRootFilesystem:true,allowPrivilegeEscalation:false,capabilities:{drop:['ALL']}}}]}}}});
        items.push({apiVersion:'v1',kind:'Service',metadata:{name,namespace:ns},spec:{type:'ClusterIP',ports:[{port:8080,targetPort:'http'}]}});
    }
    const templateBytes=bytes({apiVersion:'v1',kind:'List',items});
    const review=reviewProductionRelease(releaseBytes,bindingBytes,manifests,expected,now);
    const plan=planApplicationManifest(templateBytes,review);
    const bundle={releaseBytes,bindingBytes,manifests,expected,templateBytes,infrastructureCommit:'3'.repeat(40)};
    const context={authorizationId:id,jobName:env.JOB_NAME,buildNumber:env.BUILD_NUMBER,infrastructureCommit:bundle.infrastructureCommit,
        releaseSha256:expected.releaseSha256,bindingSha256:expected.bindingSha256,manifestSha256:plan.manifestSha256,
        clusterUID:'11111111-1111-1111-1111-111111111111',namespaceUID:'22222222-2222-2222-2222-222222222222',
        databaseContainerId:'5'.repeat(64),databaseImage:review.infrastructure.postgres,databaseFingerprint:'NO_TODOS_TABLE',
        backupSha256:'8'.repeat(64),stagingEvidenceSha256:'9'.repeat(64)};
    const document={schemaVersion:1,environment:'PROD',decision:'APPROVED',issuedAt:new Date(now-1000).toISOString(),expiresAt:new Date(now+899000).toISOString(),context,
        reviews:{registry:'VERIFIED',rawScan:'VERIFIED',infrastructure:'VERIFIED',staging:'VERIFIED',backupRestore:'VERIFIED'}};
    return {bundle,context,document,release,plan};
}
module.exports={fixture};
