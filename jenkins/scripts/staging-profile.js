'use strict';

// Fresh release -> separate STAGING plan. No approval, lock, apply or issuer API.
const {createHash}=require('node:crypto');
const {reviewProductionRelease}=require('./prod-release');
const {planApplicationManifest}=require('./adapters/prod-kind');
const profile=Object.freeze({environment:'STAGING',namespace:'capstone-staging',
    clusterUID:'5729b5cd-37a0-42f4-8c6b-1db11df2afe3',namespaceUID:'4ad2daa6-a9fa-4858-8fc4-e9a5b3eed321',
    databaseContainer:'capstone-staging-db-postgres-1',databaseSecret:'capstone-staging-database',
    databaseService:'staging-database',databaseEndpoint:'staging-database-external',
    databaseName:'todolist_staging',databaseAdmin:'capstone_staging_admin'});
const sha=b=>createHash('sha256').update(b).digest('hex');
function check(ok,code){if(!ok)throw new Error(code);}
function planStagingRelease(bundle,now){
    // Reuse only the existing non-authorizing metadata/scan-binding validator.
    // A PROD lease or decision is neither an input nor an output of this planner.
    check(bundle&&Object.keys(bundle).sort().join('|')===
        'bindingBytes|expected|infrastructureCommit|manifests|releaseBytes|templateBytes','INVALID_STAGING_BUNDLE');
    check(/^[a-f0-9]{40}$/.test(bundle.infrastructureCommit),'INVALID_STAGING_SOURCE');
    const reviewed=reviewProductionRelease(bundle.releaseBytes,bundle.bindingBytes,bundle.manifests,bundle.expected,now);
    const original=planApplicationManifest(bundle.templateBytes,reviewed);
    const manifest=JSON.parse(original.manifestBytes);
    for(const item of manifest.items){
        check(item.metadata.namespace==='capstone-prod','STAGING_TEMPLATE_NAMESPACE_MISMATCH');
        item.metadata.namespace=profile.namespace;
        if(item.kind==='ConfigMap'){
            check(item.metadata.name==='nginx-prod','STAGING_CONFIGMAP_MISMATCH');item.metadata.name='nginx-staging';
        }
        if(item.kind==='Deployment'){
            item.spec.replicas=1; // Additional lab environment: one instance per tier.
            const pod=item.spec.template;
            pod.metadata=pod.metadata||{};pod.metadata.labels=pod.metadata.labels||{};
            pod.metadata.labels['capstone-environment']='staging';
            for(const volume of pod.spec.volumes||[]){
                if(volume.configMap){
                    check(volume.configMap.name==='nginx-prod','STAGING_CONFIGMAP_REFERENCE_MISMATCH');
                    volume.configMap.name='nginx-staging';
                }
            }
            const container=pod.spec.containers[0];
            check(!container.envFrom?.length,'STAGING_ENVFROM_NOT_ALLOWED');
            for(const env of container.env||[]){
                if(env.valueFrom){
                    const ref=env.valueFrom.secretKeyRef;
                    check(item.metadata.name==='backend'&&ref&&ref.name==='capstone-prod-database'&&
                        ['DATABASE_HOST','DATABASE_PORT','DATABASE_NAME','DATABASE_USER','DATABASE_PASSWORD'].includes(ref.key)&&
                        env.name===ref.key&&Object.keys(env.valueFrom).length===1,'STAGING_DATABASE_REFERENCE_MISMATCH');
                    ref.name=profile.databaseSecret;
                }
                if(env.name.startsWith('DATABASE_'))check(env.valueFrom?.secretKeyRef?.name===profile.databaseSecret,
                    'STAGING_INLINE_DATABASE_NOT_ALLOWED');
            }
            if(item.metadata.name==='backend'){
                const keys=(container.env||[]).filter(e=>e.name.startsWith('DATABASE_')).map(e=>e.name).sort();
                check(keys.join('|')==='DATABASE_HOST|DATABASE_NAME|DATABASE_PASSWORD|DATABASE_PORT|DATABASE_USER',
                    'STAGING_DATABASE_ENV_INCOMPLETE');
            }
        }
        if(item.metadata.labels?.['capstone-environment']==='prod')item.metadata.labels['capstone-environment']='staging';
    }
    const manifestBytes=Buffer.from(JSON.stringify(manifest,null,2)+'\n');
    check(!/capstone-prod|nginx-prod|prod-database/.test(manifestBytes.toString()),'STAGING_PROD_REFERENCE_REMAINS');
    return {environment:'STAGING',namespace:profile.namespace,namespaceUID:profile.namespaceUID,clusterUID:profile.clusterUID,
        manifestBytes,manifestSha256:sha(manifestBytes),releaseSha256:reviewed.releaseSha256,
        bindingSha256:reviewed.bindingSha256,infrastructureCommit:bundle.infrastructureCommit,
        resourceCount:7,deploymentAuthorized:false,applyAvailable:false,
        pendingRequirements:['AUTHENTICATED_REGISTRY_CONTENT','TRUSTED_RAW_SCAN_REVIEW',
            'STAGING_TARGET_AND_DATABASE_BINDING','STAGING_EXCLUSIVE_LOCK','STAGING_IMAGE_TRANSPORT',
            'REVIEWED_STAGING_EXECUTOR','CURRENT_BACKUP_AND_RESTORE']};
}
module.exports=Object.freeze({profile,planStagingRelease});
