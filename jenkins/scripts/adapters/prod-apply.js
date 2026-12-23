'use strict';

// Trusted-executor apply path. No issuer, publication, image pull/import or cleanup.
const {spawnSync}=require('node:child_process');
const {createHash}=require('node:crypto');
const {assertProdLease}=require('../prod-control');
const {reviewProductionRelease}=require('../prod-release');
const {createReadOnlyKindObserver,planApplicationManifest}=require('./prod-kind');
const sha=b=>createHash('sha256').update(b).digest('hex');
const nodeNames=['devops-cluster-control-plane','devops-cluster-worker','devops-cluster-worker2'];
const services=['backend','frontend','nginx'];
const nginxConfig='sha256:8620be11ab036abe5545e039eaba8655e43f9cf7d9a33544d20a0c9e2157353f';
const snapshotSQL=String.raw`BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout='4s';
SET LOCAL TIME ZONE 'UTC';
SELECT CASE WHEN to_regclass('public.todos') IS NULL THEN 'NO_TODOS_TABLE'
ELSE (xpath('/table/row/fingerprint/text()',query_to_xml(
$query$SELECT count(*)||'|'||md5(coalesce(string_agg(row_to_json(t)::text,'' ORDER BY t.id),'')) AS fingerprint FROM public.todos t$query$,
false,false,'')))[1]::text END;
ROLLBACK;
`;
function check(ok,code){if(!ok)throw new Error(code);}
function json(text){try{return JSON.parse(text);}catch{throw new Error('INVALID_PROD_RUNTIME_JSON');}}
function createProdApplyAdapter({run=spawnSync,observe}={}){
    // Dependency injection is for trusted transports/tests, never a source of approval.
    const observer=observe||createReadOnlyKindObserver(run).observe;
    function execute(args,input,timeout=20000){
        const r=run('docker',['--host','unix:///var/run/docker.sock',...args],
            {shell:false,encoding:'utf8',input,timeout,maxBuffer:2097152,windowsHide:true});
        check(!r.error&&!r.signal&&r.status===0,'PROD_COMMAND_FAILED');
        check(typeof r.stdout==='string'&&Buffer.byteLength(r.stdout)<=2097152,'PROD_COMMAND_OUTPUT_INVALID');
        return r.stdout.trim(); // Never log arbitrary stdout/stderr, Pod env or data.
    }
    function kube(args,input,timeout){return execute(['exec','-i','devops-cluster-control-plane','/usr/bin/kubectl',
        '--kubeconfig=/etc/kubernetes/admin.conf','--namespace','capstone-prod','--request-timeout=30s',...args],input,timeout);}
    function fingerprint(){
        const value=execute(['exec','-i','capstone-prod-db-postgres-1','psql','-U','capstone_prod_admin',
            '-d','todolist_prod','-Atq','-v','ON_ERROR_STOP=1'],snapshotSQL);
        check(value==='NO_TODOS_TABLE'||/^[0-9]+\|[a-f0-9]{32}$/.test(value),'PROD_DATABASE_SNAPSHOT_INVALID');return value;
    }
    function apply(lease,bundle){
        let stage='authorization',attempted=false;
        try{
            const context=assertProdLease(lease);
            function revalidate(){
                const current=assertProdLease(lease);
                const reviewed=reviewProductionRelease(bundle.releaseBytes,bundle.bindingBytes,bundle.manifests,bundle.expected,Date.now());
                check(bundle.infrastructureCommit===current.infrastructureCommit&&reviewed.releaseSha256===current.releaseSha256&&
                    reviewed.bindingSha256===current.bindingSha256&&bundle.expected.jobName===current.jobName&&
                    bundle.expected.buildNumber===current.buildNumber,'PROD_APPROVED_RELEASE_MISMATCH');
                const plan=planApplicationManifest(bundle.templateBytes,reviewed);
                check(plan.manifestSha256===current.manifestSha256,'PROD_APPROVED_MANIFEST_MISMATCH');return {reviewed,plan};
            }
            const {plan}=revalidate();stage='preflight';
            const live=observer();
            check(live.environment==='PROD'&&live.namespace==='capstone-prod'&&live.clusterUID===context.clusterUID&&
                live.namespaceUID===context.namespaceUID&&live.database?.containerId===context.databaseContainerId&&
                live.database.image===context.databaseImage&&live.database.healthy===true,'PROD_LIVE_TARGET_MISMATCH');
            check(fingerprint()===context.databaseFingerprint,'PROD_DATABASE_CHANGED_SINCE_APPROVAL');
            const desired=JSON.parse(plan.manifestBytes);
            const deployments=desired.items.filter(o=>o.kind==='Deployment');
            const release=JSON.parse(bundle.releaseBytes);
            // No network pull/credential distribution: exact images must already be present.
            for(const node of nodeNames)for(const d of deployments){
                const name=d.metadata.name,image=d.spec.template.spec.containers[0].image;
                const inspect=json(execute(['exec',node,'crictl','--runtime-endpoint','unix:///run/containerd/containerd.sock','inspecti',image]));
                const expected=name==='nginx'?nginxConfig:release.images[name].configDigest;
                check(inspect.status?.id===expected,'PROD_NODE_IMAGE_CONFIG_MISMATCH');
            }
            stage='server-dry-run';revalidate();
            const base=['apply','--server-side','--field-manager=capstone-prod-cd','--validate=strict','-f','-','-o','name'];
            kube([...base,'--dry-run=server'],plan.manifestBytes);
            stage='apply';revalidate();check(fingerprint()===context.databaseFingerprint,'PROD_DATABASE_CHANGED_BEFORE_APPLY');
            attempted=true;kube(base,plan.manifestBytes,45000);
            stage='rollout';
            for(const name of services){revalidate();kube(['rollout','status','deployment/'+name,'--timeout=120s'],undefined,135000);}
            stage='postverify';revalidate();
            const actual=json(kube(['get','deployments','-o','json']));
            for(const d of deployments){
                const found=actual.items?.find(o=>o.metadata.name===d.metadata.name),replicas=d.spec.replicas;
                check(found?.spec.template.spec.containers?.[0]?.image===d.spec.template.spec.containers[0].image&&
                    found.spec.replicas===replicas&&found.status?.observedGeneration>=found.metadata.generation&&
                    found.status.readyReplicas===replicas&&found.status.updatedReplicas===replicas&&
                    found.status.availableReplicas===replicas,'PROD_DEPLOYMENT_NOT_VERIFIED');
            }
            const pods=json(kube(['get','pods','-o','json'])),runtimeImages=[];
            for(const d of deployments){
                const name=d.metadata.name,desiredImage=d.spec.template.spec.containers[0].image;
                const active=pods.items?.filter(p=>p.metadata?.labels?.app===name&&!p.metadata.deletionTimestamp);
                check(active?.length===d.spec.replicas,'PROD_POD_COUNT_MISMATCH');
                for(const pod of active){
                    const status=pod.status?.containerStatuses;
                    check(pod.metadata.namespace==='capstone-prod'&&pod.status.phase==='Running'&&
                        nodeNames.includes(pod.spec?.nodeName)&&pod.spec.containers?.length===1&&
                        pod.spec.containers[0].image===desiredImage&&status?.length===1&&status[0].ready===true,'PROD_POD_NOT_VERIFIED');
                    const match=typeof status[0].imageID==='string'&&status[0].imageID.match(/(?:@|^)(sha256:[a-f0-9]{64})$/);
                    check(match,'PROD_POD_IMAGE_ID_REQUIRED');
                    let digest=match[1],descriptor,chain=[];
                    for(let depth=0;depth<5;depth++){
                        chain.push(digest);
                        descriptor=json(execute(['exec',pod.spec.nodeName,'ctr','-n','k8s.io','content','get',digest]));
                        if(descriptor.config?.digest)break;
                        const entries=descriptor.manifests;
                        check(Array.isArray(entries)&&entries.length>0,'PROD_RUNTIME_DESCRIPTOR_INVALID');
                        const selected=entries.length===1?entries:entries.filter(e=>e.platform?.os==='linux'&&e.platform?.architecture==='amd64');
                        check(selected.length===1&&/^sha256:[a-f0-9]{64}$/.test(selected[0].digest),'PROD_RUNTIME_PLATFORM_AMBIGUOUS');
                        digest=selected[0].digest;
                    }
                    const config=name==='nginx'?nginxConfig:release.images[name].configDigest;
                    check(chain.includes(desiredImage.split('@')[1])&&descriptor.config?.digest===config,'PROD_RUNTIME_IMAGE_MISMATCH');
                    runtimeImages.push({pod:pod.metadata.name,node:pod.spec.nodeName,configDigest:config,approvedDigest:desiredImage.split('@')[1]});
                }
            }
            const svc=json(kube(['get','service','nginx','-o','json']));
            check(svc.spec?.type==='ClusterIP'&&/^10\.96\.\d+\.\d+$/.test(svc.spec.clusterIP),'PROD_GATEWAY_NOT_PRIVATE');
            function http(path){return json(execute(['exec','devops-cluster-control-plane','curl','--fail','--silent',
                '--show-error','--max-time','10','http://'+svc.spec.clusterIP+path]));}
            const ready=http('/ready'),todos=http('/api/todos');
            check(ready.status==='ready'&&ready.database==='connected'&&Array.isArray(todos),'PROD_API_NOT_VERIFIED');
            const after=fingerprint();
            const same=after===context.databaseFingerprint;
            const bootstrap=context.databaseFingerprint==='NO_TODOS_TABLE'&&after==='0|d41d8cd98f00b204e9800998ecf8427e';
            check(same||bootstrap,'PROD_DATABASE_POSTCHECK_FAILED');
            const receipt={schemaVersion:1,environment:'PROD',releaseSha256:context.releaseSha256,
                manifestSha256:plan.manifestSha256,clusterUID:context.clusterUID,namespaceUID:context.namespaceUID,
                databaseContainerId:context.databaseContainerId,databaseFingerprint:after,
                deploymentNames:services,runtimeImages,ready:true,todoReadVerified:true,schemaBootstrapped:bootstrap,
                verifiedAt:new Date().toISOString()};
            stage='receipt';revalidate();const verificationSha256=sha(Buffer.from(JSON.stringify(receipt)));
            lease.complete(verificationSha256);
            return {status:'PASS',applyAttempted:true,receipt,verificationSha256,historyRetained:true,automaticRollback:false};
        }catch(error){return {status:'BLOCKED',stage,applyAttempted:attempted,
            code:/^[A-Z_]+$/.test(error.message)?error.message:'PROD_APPLY_FAILED',automaticRollback:false};}
    }
    return Object.freeze({apply});
}
module.exports=Object.freeze({createProdApplyAdapter});
