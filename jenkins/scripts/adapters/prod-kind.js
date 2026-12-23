'use strict';

// Real read-only Kind observation and manifest planning. There is NO apply API.
// Existing Docker operators are trusted in the accepted shared-platform lab.
const {spawnSync} = require('node:child_process');
const {createHash} = require('node:crypto');
const {infrastructure} = require('../prod-release');
const namespace = 'capstone-prod';
const engine = '252d5696-645c-4659-856d-8e42b4e849b4';
const clusterUID = '5729b5cd-37a0-42f4-8c6b-1db11df2afe3';
const namespaceUID = '584a98f9-fb6e-4941-8945-a5891b762dce';
const controlPlane = 'devops-cluster-control-plane';
const names = ['backend','frontend','nginx'];
const hash = b => createHash('sha256').update(b).digest('hex');
function check(ok,code){if(!ok)throw new Error(code);}
function parse(text){try{return JSON.parse(text);}catch{throw new Error('INVALID_KIND_JSON');}}
const queries = Object.freeze({
    cluster:['namespace','kube-system'], namespace:['namespace',namespace],
    deployments:['deployments','-n',namespace], pods:['pods','-n',namespace],
    service:['service','prod-database','-n',namespace],
    endpoint:['endpointslice','prod-database-external','-n',namespace]
});
function createReadOnlyKindObserver(run=spawnSync){
    // run is a trusted transport dependency for tests, not a workspace-provided proof.
    function execute(args){
        const result=run('docker',['--host','unix:///var/run/docker.sock',...args],
            {shell:false,encoding:'utf8',timeout:15000,maxBuffer:2097152,windowsHide:true});
        check(!result.error && !result.signal && result.status===0,'KIND_READ_FAILED');
        check(typeof result.stdout==='string' && typeof result.stderr==='string' &&
            result.stderr.trim()==='' && Buffer.byteLength(result.stdout)<=2097152,'UNSAFE_KIND_OUTPUT');
        return result.stdout.trim();
    }
    function query(name){
        check(Object.hasOwn(queries,name),'UNKNOWN_KIND_QUERY');
        return parse(execute(['exec',controlPlane,'/usr/bin/kubectl',
            '--kubeconfig=/etc/kubernetes/admin.conf','get',...queries[name],'-o','json']));
    }
    function observe(){
        check(execute(['info','--format','{{.ID}}'])===engine,'PROD_ENGINE_MISMATCH');
        const cluster=query('cluster'), ns=query('namespace');
        check(cluster.metadata?.uid===clusterUID && ns.metadata?.uid===namespaceUID &&
            ns.metadata?.name===namespace,'PROD_CLUSTER_NAMESPACE_MISMATCH');
        check(ns.metadata.labels?.['pod-security.kubernetes.io/enforce']==='restricted','PROD_NAMESPACE_NOT_RESTRICTED');
        const dbList=parse(execute(['inspect','capstone-prod-db-postgres-1']));
        check(Array.isArray(dbList) && dbList.length===1,'INVALID_PROD_DATABASE');
        const db=dbList[0], svc=query('service'), endpoint=query('endpoint');
        check(db.Image===infrastructure.postgres && db.State?.Health?.Status==='healthy' &&
            !db.State.OOMKilled && typeof db.Id==='string' && /^[a-f0-9]{64}$/.test(db.Id),'PROD_DATABASE_NOT_READY');
        check(Object.values(db.NetworkSettings?.Ports||{}).every(v=>v===null),'PROD_DATABASE_PORT_EXPOSED');
        const ip=db.NetworkSettings?.Networks?.kind?.IPAddress;
        check(typeof ip==='string' && /^172\.20\.\d+\.\d+$/.test(ip),'PROD_DATABASE_NETWORK_MISMATCH');
        check(svc.metadata?.namespace===namespace && svc.spec?.type==='ClusterIP' &&
            !svc.spec.externalIPs?.length && svc.spec.ports?.length===1 && svc.spec.ports[0].port===5432,'PROD_DATABASE_SERVICE_MISMATCH');
        check(endpoint.metadata?.namespace===namespace && endpoint.addressType==='IPv4' &&
            endpoint.metadata.labels?.['kubernetes.io/service-name']==='prod-database' &&
            endpoint.metadata.annotations?.['capstone.database-container-id']===db.Id &&
            endpoint.metadata.annotations?.['capstone.database-image']===db.Image &&
            endpoint.endpoints?.length===1 && endpoint.endpoints[0].addresses?.length===1 &&
            endpoint.endpoints[0].addresses[0]===ip && endpoint.endpoints[0].conditions?.ready===true &&
            endpoint.ports?.length===1 && endpoint.ports[0].port===5432,'PROD_DATABASE_ENDPOINT_MISMATCH');
        const deployments=query('deployments'), pods=query('pods');
        check(Array.isArray(deployments.items) && Array.isArray(pods.items),'INVALID_PROD_INVENTORY');
        check(deployments.items.every(d=>d.metadata?.namespace===namespace && names.includes(d.metadata.name)), 'UNEXPECTED_PROD_DEPLOYMENT');
        // Explicit allowlist prevents returning raw inspect/Pod env, passwords or logs.
        return {environment:'PROD',namespace,clusterUID,namespaceUID,
            database:{containerId:db.Id,image:db.Image,ipv4:ip,healthy:true},
            deployments:deployments.items.map(d=>({name:d.metadata.name,uid:d.metadata.uid,
                desired:d.spec?.replicas,ready:d.status?.readyReplicas||0})),
            pods:pods.items.map(p=>({name:p.metadata?.name,phase:p.status?.phase})),
            readOnly:true,deploymentAuthorized:false,deploymentEligibility:'BLOCKED'};
    }
    return Object.freeze({observe});
}
function planApplicationManifest(templateBytes,review){
    check(Buffer.isBuffer(templateBytes) && templateBytes.length>0 && templateBytes.length<=1048576,'INVALID_PROD_TEMPLATE');
    check(review?.environment==='PROD' && review.namespace===namespace &&
        review.releaseMetadataVerified===true && review.scanBindingConsistencyVerified===true &&
        /^[a-f0-9]{64}$/.test(review.releaseSha256),'PROD_RELEASE_REVIEW_REQUIRED');
    // This review remains non-authorizing even if supplied by an untrusted caller.
    const template=parse(templateBytes.toString('utf8'));
    check(template.apiVersion==='v1' && template.kind==='List' && template.items?.length===8,'INVALID_PROD_TEMPLATE');
    const inventory=template.items.map(o=>o.kind+'/'+o.metadata?.name).sort().join(',');
    check(inventory==='ConfigMap/nginx-prod,Deployment/backend,Deployment/frontend,Deployment/nginx,Namespace/capstone-prod,Service/backend,Service/frontend,Service/nginx','UNEXPECTED_PROD_RESOURCE');
    const items=[];
    for(const item of template.items){
        if(item.kind==='Namespace'){continue;} // Bootstrap namespace security is never reapplied.
        check(item.metadata.namespace===namespace,'CROSS_NAMESPACE_RESOURCE');
        if(item.kind==='Service')check(item.spec.type==='ClusterIP' && !item.spec.externalIPs?.length &&
            !item.spec.loadBalancerIP && item.spec.ports?.every(p=>!p.nodePort),'PUBLIC_SERVICE_NOT_ALLOWED');
        if(item.kind==='Deployment'){
            const pod=item.spec.template.spec;
            check(!pod.hostNetwork && !pod.hostPID && !pod.hostIPC && !pod.initContainers?.length &&
                !pod.ephemeralContainers?.length && pod.automountServiceAccountToken===false &&
                pod.securityContext?.runAsNonRoot===true && pod.securityContext.runAsUser>0 &&
                pod.containers?.length===1,'UNSAFE_PROD_POD');
            check((pod.volumes||[]).every(v=>Object.keys(v).every(k=>['name','emptyDir','configMap'].includes(k))), 'UNSAFE_PROD_VOLUME');
            const c=pod.containers[0],security=c.securityContext;
            check(security?.readOnlyRootFilesystem===true && security.allowPrivilegeEscalation===false &&
                security.capabilities?.drop?.includes('ALL') && !security.capabilities.add?.length && !security.privileged,'UNSAFE_PROD_CONTAINER');
            const name=item.metadata.name;
            const image=name==='nginx'?'docker.io/library/capstone-nginx@'+infrastructure.nginx:review.applications?.[name];
            check(typeof image==='string' && (name==='nginx' ||
                new RegExp('^ghcr\\.io/ninhdn93/capstone-'+name+'@sha256:[a-f0-9]{64}$').test(image)), 'INVALID_PROD_APPLICATION_REFERENCE');
            c.image=image;
            c.imagePullPolicy='Never'; // Reviewed offline import; never distribute registry credentials to pods.
        }
        items.push(item);
    }
    const bytes=Buffer.from(JSON.stringify({apiVersion:'v1',kind:'List',items},null,2)+'\n');
    return {manifestBytes:bytes,manifestSha256:hash(bytes),sourceTemplateSha256:hash(templateBytes),
        releaseSha256:review.releaseSha256,namespace,resourceCount:7,
        deploymentAuthorized:false,applyAvailable:false};
}
module.exports=Object.freeze({createReadOnlyKindObserver,planApplicationManifest});
if(require.main===module){
    try{check(process.argv.length===3 && process.argv[2]==='--observe','OBSERVE_ONLY');
        console.log(JSON.stringify(createReadOnlyKindObserver().observe(),null,2));}
    catch(error){console.error(/^[A-Z_]+$/.test(error.message)?error.message:'PROD_OBSERVATION_FAILED');process.exitCode=1;}
}
