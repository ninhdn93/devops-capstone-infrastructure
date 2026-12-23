'use strict';

// Register exact, already-cached OCI content. No pull, credentials, blob rewrite,
// workload apply, image removal or archive extraction. Trusted Docker operator only.
const {spawnSync}=require('node:child_process');
const {createHash}=require('node:crypto');
const nodes=Object.freeze(['devops-cluster-control-plane','devops-cluster-worker','devops-cluster-worker2']);
const engine='252d5696-645c-4659-856d-8e42b4e849b4';
const digest=b=>'sha256:'+createHash('sha256').update(b).digest('hex');
const hash=/^sha256:[a-f0-9]{64}$/;
const refs=/^(?:ghcr\.io\/ninhdn93\/capstone-(?:backend|frontend)|docker\.io\/library\/capstone-(?:nginx|postgres))@(sha256:[a-f0-9]{64})$/;
const plans=new WeakSet();
function check(ok,code){if(!ok)throw new Error(code);}
function parse(b){try{return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(b));}catch{throw new Error('INVALID_OCI_JSON');}}
function bytes(b){check(Buffer.isBuffer(b)&&b.length>0&&b.length<=2097152,'INVALID_OCI_BYTES');}
function planCachedImage(manifestBytes,configBytes,expected){
    check(expected&&Object.keys(expected).sort().join('|')==='configDigest|reference','INVALID_CACHE_EXPECTATION');
    const match=typeof expected.reference==='string'&&expected.reference.match(refs);
    check(match&&typeof expected.configDigest==='string'&&hash.test(expected.configDigest),'INVALID_CACHE_REFERENCE');
    bytes(manifestBytes);bytes(configBytes);
    check(digest(manifestBytes)===match[1]&&digest(configBytes)===expected.configDigest,'CACHE_BYTES_MISMATCH');
    const manifest=parse(manifestBytes),config=parse(configBytes);
    check(manifest.schemaVersion===2&&manifest.mediaType==='application/vnd.oci.image.manifest.v1+json'&&
        manifest.config?.digest===expected.configDigest&&manifest.config.size===configBytes.length&&
        manifest.config.mediaType==='application/vnd.oci.image.config.v1+json','CACHE_MANIFEST_MISMATCH');
    check(config.os==='linux'&&config.architecture==='amd64','CACHE_PLATFORM_MISMATCH');
    check(Array.isArray(manifest.layers)&&manifest.layers.length>0&&manifest.layers.length<=128&&
        manifest.layers.every(l=>hash.test(l.digest)&&Number.isSafeInteger(l.size)&&l.size>0&&
            ['application/vnd.oci.image.layer.v1.tar+gzip','application/vnd.oci.image.layer.v1.tar',
                'application/vnd.oci.image.layer.v1.tar+zstd'].includes(l.mediaType)),'CACHE_LAYERS_INVALID');
    const descriptor={mediaType:manifest.mediaType,digest:match[1],size:manifestBytes.length,
        platform:{os:'linux',architecture:'amd64'},annotations:{
            'io.containerd.image.name':expected.reference,'org.opencontainers.image.ref.name':expected.reference}};
    return metadataPlan(descriptor,expected.configDigest,manifest.layers.map(l=>l.digest));
}
function planCachedIndex(indexBytes,manifestBytes,configBytes,expected){
    check(expected&&Object.keys(expected).sort().join('|')==='configDigest|reference','INVALID_CACHE_EXPECTATION');
    const match=typeof expected.reference==='string'&&expected.reference.match(refs);
    bytes(indexBytes);bytes(manifestBytes);
    check(match&&digest(indexBytes)===match[1],'CACHE_BYTES_MISMATCH');
    const index=parse(indexBytes);
    check(index.schemaVersion===2&&index.mediaType==='application/vnd.oci.image.index.v1+json'&&Array.isArray(index.manifests),'CACHE_INDEX_INVALID');
    const selected=index.manifests.filter(d=>d.platform?.os==='linux'&&d.platform?.architecture==='amd64');
    check(selected.length===1&&selected[0].digest===digest(manifestBytes)&&selected[0].size===manifestBytes.length,'CACHE_INDEX_PLATFORM_MISMATCH');
    const child=planCachedImage(manifestBytes,configBytes,{reference:expected.reference.split('@')[0]+'@'+selected[0].digest,configDigest:expected.configDigest});
    return metadataPlan({mediaType:index.mediaType,digest:match[1],size:indexBytes.length,
        platform:{os:'linux',architecture:'amd64'},annotations:{'io.containerd.image.name':expected.reference,
            'org.opencontainers.image.ref.name':expected.reference}},child.configDigest,child.layerDigests,[selected[0].digest]);
}
function metadataPlan(descriptor,configDigest,layerDigests,additionalDescriptors=[]){
    const indexBytes=Buffer.from(JSON.stringify({schemaVersion:2,mediaType:'application/vnd.oci.image.index.v1+json',manifests:[descriptor]})+'\n');
    // A minimal ustar archive containing public metadata only. Blob content must
    // already exist on each node and is verified before registration.
    function entry(name,data){
        const header=Buffer.alloc(512);header.write(name,0,100,'ascii');
        for(const [offset,len,value]of [[100,8,0o644],[108,8,0],[116,8,0],[124,12,data.length],[136,12,0]])
            header.write(value.toString(8).padStart(len-1,'0')+'\0',offset,len,'ascii');
        header.fill(32,148,156);header[156]=48;header.write('ustar\0',257,6,'ascii');header.write('00',263,2,'ascii');
        const sum=header.reduce((a,b)=>a+b,0);header.write(sum.toString(8).padStart(6,'0')+'\0 ',148,8,'ascii');
        return Buffer.concat([header,data,Buffer.alloc((512-data.length%512)%512)]);
    }
    const archive=Buffer.concat([entry('oci-layout',Buffer.from('{"imageLayoutVersion":"1.0.0"}\n')),
        entry('index.json',indexBytes),Buffer.alloc(1024)]);
    const plan=Object.freeze({reference:descriptor.annotations['io.containerd.image.name'],manifestDigest:descriptor.digest,configDigest,
        descriptorMediaType:descriptor.mediaType,descriptorSize:descriptor.size,
        manifestSha256:descriptor.digest,archiveSha256:digest(archive),layerDigests:Object.freeze([...layerDigests]),
        additionalDescriptors:Object.freeze([...additionalDescriptors]),
        // Return a copy: callers cannot mutate the transport archive after validation.
        archive:()=>Buffer.from(archive),registrationAuthorized:false,workloadApplied:false});
    plans.add(plan);return plan;
}
function createKindCacheRegistrar(run=spawnSync){
    function call(args,input){
        const r=run('docker',['--host','unix:///var/run/docker.sock',...args],
            {shell:false,input,timeout:45000,maxBuffer:4194304,windowsHide:true});
        check(!r.error&&!r.signal&&r.status===0,'CACHE_COMMAND_FAILED');
        return Buffer.isBuffer(r.stdout)?r.stdout:Buffer.from(r.stdout||'');
    }
    function register(plan){
        check(plans.has(plan),'VALIDATED_CACHE_PLAN_REQUIRED');
        check(call(['info','--format','{{.ID}}']).toString().trim()===engine,'CACHE_ENGINE_MISMATCH');
        const observed=[];
        // All-node preflight before the first metadata mutation.
        for(const node of nodes){
            const content=d=>call(['exec',node,'ctr','-n','k8s.io','content','get',d]);
            const manifest=content(plan.manifestDigest),config=content(plan.configDigest);
            check(digest(manifest)===plan.manifestDigest&&digest(config)===plan.configDigest,'CACHE_NODE_CONTENT_MISMATCH');
            check(plan.additionalDescriptors.every(d=>digest(content(d))===d),'CACHE_NODE_DESCRIPTOR_MISMATCH');
            const available=new Set(call(['exec',node,'ctr','-n','k8s.io','content','ls','-q']).toString().trim().split(/\s+/));
            check(plan.layerDigests.every(d=>available.has(d)),'CACHE_NODE_LAYER_MISSING');
            const existing=call(['exec',node,'ctr','-n','k8s.io','images','ls','-q']).toString().trim().split(/\s+/).includes(plan.reference);
            if(existing){
                const current=parse(call(['exec',node,'crictl','--runtime-endpoint','unix:///run/containerd/containerd.sock','inspecti',plan.reference]));
                check(current.status?.id===plan.configDigest,'CACHE_EXISTING_REFERENCE_CONFLICT');
            }
            observed.push({node,existing});
        }
        const result=[];
        for(const {node,existing}of observed){
            if(!existing)call(['exec','-i',node,'ctr','-n','k8s.io','images','import','--local','--no-unpack',
                '--label','io.cri-containerd.image=managed','-'],plan.archive());
            const inspected=parse(call(['exec',node,'crictl','--runtime-endpoint','unix:///run/containerd/containerd.sock','inspecti',plan.reference]));
            check(inspected.status?.id===plan.configDigest,'CACHE_REGISTRATION_NOT_VERIFIED');
            result.push({node,alreadyRegistered:existing,configDigest:plan.configDigest});
        }
        return {reference:plan.reference,nodes:result,metadataOnly:true,workloadApplied:false};
    }
    return Object.freeze({register});
}
module.exports=Object.freeze({planCachedImage,planCachedIndex,createKindCacheRegistrar});
