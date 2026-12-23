'use strict';

// Separate STAGING read-only observer. There is NO approval or apply API.
// Existing Docker operators are trusted in the accepted shared-platform lab.
const {spawnSync} = require('node:child_process');
const {infrastructure} = require('../prod-release');
const namespace = 'capstone-staging';
const engine = '252d5696-645c-4659-856d-8e42b4e849b4';
const clusterUID = '5729b5cd-37a0-42f4-8c6b-1db11df2afe3';
const namespaceUID = '4ad2daa6-a9fa-4858-8fc4-e9a5b3eed321';
const controlPlane = 'devops-cluster-control-plane';
const names = ['backend','frontend','nginx'];
function check(ok,code){if(!ok)throw new Error(code);}
function parse(text){try{return JSON.parse(text);}catch{throw new Error('INVALID_KIND_JSON');}}
const queries = Object.freeze({
    cluster:['namespace','kube-system'], namespace:['namespace',namespace],
    deployments:['deployments','-n',namespace], pods:['pods','-n',namespace],
    service:['service','staging-database','-n',namespace],
    endpoint:['endpointslice','staging-database-external','-n',namespace]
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
        check(execute(['info','--format','{{.ID}}'])===engine,'STAGING_ENGINE_MISMATCH');
        const cluster=query('cluster'), ns=query('namespace');
        check(cluster.metadata?.uid===clusterUID && ns.metadata?.uid===namespaceUID &&
            ns.metadata?.name===namespace,'STAGING_CLUSTER_NAMESPACE_MISMATCH');
        check(ns.metadata.labels?.['pod-security.kubernetes.io/enforce']==='restricted','STAGING_NAMESPACE_NOT_RESTRICTED');
        const dbList=parse(execute(['inspect','capstone-staging-db-postgres-1']));
        check(Array.isArray(dbList) && dbList.length===1,'INVALID_STAGING_DATABASE');
        const db=dbList[0], svc=query('service'), endpoint=query('endpoint');
        check(db.Image===infrastructure.postgres && db.State?.Health?.Status==='healthy' &&
            !db.State.OOMKilled && typeof db.Id==='string' && /^[a-f0-9]{64}$/.test(db.Id),'STAGING_DATABASE_NOT_READY');
        check(Object.values(db.NetworkSettings?.Ports||{}).every(v=>v===null),'STAGING_DATABASE_PORT_EXPOSED');
        const ip=db.NetworkSettings?.Networks?.kind?.IPAddress;
        check(typeof ip==='string' && /^172\.20\.\d+\.\d+$/.test(ip),'STAGING_DATABASE_NETWORK_MISMATCH');
        check(svc.metadata?.namespace===namespace && svc.spec?.type==='ClusterIP' &&
            !svc.spec.externalIPs?.length && svc.spec.ports?.length===1 && svc.spec.ports[0].port===5432,'STAGING_DATABASE_SERVICE_MISMATCH');
        check(endpoint.metadata?.namespace===namespace && endpoint.addressType==='IPv4' &&
            endpoint.metadata.labels?.['kubernetes.io/service-name']==='staging-database' &&
            endpoint.metadata.annotations?.['capstone.database-container-id']===db.Id &&
            endpoint.metadata.annotations?.['capstone.database-image']===db.Image &&
            endpoint.endpoints?.length===1 && endpoint.endpoints[0].addresses?.length===1 &&
            endpoint.endpoints[0].addresses[0]===ip && endpoint.endpoints[0].conditions?.ready===true &&
            endpoint.ports?.length===1 && endpoint.ports[0].port===5432,'STAGING_DATABASE_ENDPOINT_MISMATCH');
        const deployments=query('deployments'), pods=query('pods');
        check(Array.isArray(deployments.items) && Array.isArray(pods.items),'INVALID_STAGING_INVENTORY');
        check(deployments.items.every(d=>d.metadata?.namespace===namespace && names.includes(d.metadata.name)), 'UNEXPECTED_STAGING_DEPLOYMENT');
        // Explicit allowlist prevents returning raw inspect/Pod env, passwords or logs.
        return {environment:'STAGING',namespace,clusterUID,namespaceUID,
            database:{containerId:db.Id,image:db.Image,ipv4:ip,healthy:true},
            deployments:deployments.items.map(d=>({name:d.metadata.name,uid:d.metadata.uid,
                desired:d.spec?.replicas,ready:d.status?.readyReplicas||0})),
            pods:pods.items.map(p=>({name:p.metadata?.name,phase:p.status?.phase})),
            readOnly:true,deploymentAuthorized:false,deploymentEligibility:'BLOCKED'};
    }
    return Object.freeze({observe});
}

module.exports=Object.freeze({createReadOnlyKindObserver});
