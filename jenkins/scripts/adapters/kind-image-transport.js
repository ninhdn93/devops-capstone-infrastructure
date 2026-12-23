'use strict';

// Trusted Linux Docker operator. Retains all exported archives; no cleanup,
// registry login/pull, workload mutation or implicit deployment authorization.
const fs=require('node:fs');
const {spawnSync}=require('node:child_process');
const {createHash}=require('node:crypto');
const {planCachedImage,planCachedIndex,createKindCacheRegistrar}=require('./kind-image-cache');
const nodes=['devops-cluster-control-plane','devops-cluster-worker','devops-cluster-worker2'];
const sha=b=>'sha256:'+createHash('sha256').update(b).digest('hex');
function check(ok,code){if(!ok)throw new Error(code);}
function selectExportedImage(indexBytes,manifestBytes,configBytes,expected){
    check(expected&&Object.keys(expected).sort().join('|')==='configDigest|reference|sourceIndex'&&
        /^sha256:[a-f0-9]{64}$/.test(expected.sourceIndex),'INVALID_TRANSPORT_EXPECTATION');
    check(Buffer.isBuffer(indexBytes)&&indexBytes.length>0&&indexBytes.length<=2097152&&
        sha(indexBytes)===expected.sourceIndex,'TRANSPORT_SOURCE_INDEX_MISMATCH');
    let index;try{index=JSON.parse(indexBytes);}catch{throw Error('INVALID_TRANSPORT_INDEX');}
    check(index.schemaVersion===2&&index.mediaType==='application/vnd.oci.image.index.v1+json'&&
        Array.isArray(index.manifests),'INVALID_TRANSPORT_INDEX');
    const selected=index.manifests.filter(d=>d.platform?.os==='linux'&&d.platform?.architecture==='amd64');
    check(selected.length===1&&typeof expected.reference==='string'&&
        (selected[0].digest===expected.reference.split('@')[1]||expected.sourceIndex===expected.reference.split('@')[1])&&
        selected[0].digest===sha(manifestBytes)&&selected[0].size===manifestBytes.length,
        'TRANSPORT_PLATFORM_MANIFEST_MISMATCH');
    if(expected.reference.split('@')[1]===expected.sourceIndex)
        return planCachedIndex(indexBytes,manifestBytes,configBytes,{reference:expected.reference,configDigest:expected.configDigest});
    return planCachedImage(manifestBytes,configBytes,{reference:expected.reference,configDigest:expected.configDigest});
}
function createKindImageTransport({run=spawnSync}={}){
    function call(command,args,limit=4194304,timeout=45000){
        const r=run(command,args,{shell:false,timeout,maxBuffer:limit,windowsHide:true});
        check(!r.error&&!r.signal&&r.status===0,'IMAGE_TRANSPORT_COMMAND_FAILED');
        return Buffer.isBuffer(r.stdout)?r.stdout:Buffer.from(r.stdout||'');
    }
    const docker=args=>call('docker',['--host','unix:///var/run/docker.sock',...args]);
    function load(expected){
        check(process.platform==='linux'&&process.getuid()===1000,'TRANSPORT_EXECUTOR_REQUIRED');
        check(expected&&/^sha256:[a-f0-9]{64}$/.test(expected.sourceIndex)&&
            /^sha256:[a-f0-9]{64}$/.test(expected.configDigest)&&
            /^(?:ghcr\.io\/ninhdn93\/capstone-(?:backend|frontend)|docker\.io\/library\/capstone-(?:nginx|postgres))@sha256:[a-f0-9]{64}$/.test(expected.reference),
            'INVALID_TRANSPORT_EXPECTATION');
        check(docker(['info','--format','{{.ID}}']).toString().trim()==='252d5696-645c-4659-856d-8e42b4e849b4','TRANSPORT_ENGINE_MISMATCH');
        // New private directory on every run; never overwrite an earlier archive.
        const root=fs.mkdtempSync('/tmp/capstone-kind-image-');fs.chmodSync(root,0o700);
        const original=root+'/docker-export.tar',layout=root+'/layout',archive=root+'/canonical-oci.tar';
        call('docker',['--host','unix:///var/run/docker.sock','image','save','--output',original,expected.sourceIndex],4194304,180000);
        const entries=call('tar',['-tf',original]).toString().trim().split('\n');
        check(entries.length>0&&entries.length<=1024&&entries.every(p=>
            /^(?:blobs\/?|blobs\/sha256\/?|blobs\/sha256\/[a-f0-9]{64}|index.json|oci-layout|manifest.json|repositories)$/.test(p)),
            'UNEXPECTED_DOCKER_EXPORT_PATH');
        fs.mkdirSync(layout,{mode:0o700});call('tar',['-xf',original,'-C',layout],4194304,180000);
        function blob(d){
            check(/^sha256:[a-f0-9]{64}$/.test(d),'INVALID_TRANSPORT_DIGEST');
            const path=layout+'/blobs/sha256/'+d.slice(7),s=fs.lstatSync(path);
            check(s.isFile()&&!s.isSymbolicLink()&&s.size>0&&s.size<=2097152,'INVALID_TRANSPORT_BLOB');
            return fs.readFileSync(path);
        }
        const index=blob(expected.sourceIndex),parsedIndex=JSON.parse(index);
        const selected=parsedIndex.manifests?.filter(d=>d.platform?.os==='linux'&&d.platform?.architecture==='amd64');
        check(selected?.length===1,'TRANSPORT_PLATFORM_MANIFEST_MISMATCH');
        const manifest=blob(selected[0].digest),config=blob(expected.configDigest);
        const plan=selectExportedImage(index,manifest,config,expected);
        const descriptor={mediaType:plan.descriptorMediaType,digest:plan.manifestDigest,
            size:plan.descriptorSize,platform:{os:'linux',architecture:'amd64'},annotations:{
                'io.containerd.image.name':plan.reference,'org.opencontainers.image.ref.name':plan.reference}};
        fs.writeFileSync(layout+'/index.json',JSON.stringify({schemaVersion:2,mediaType:'application/vnd.oci.image.index.v1+json',manifests:[descriptor]})+'\n');
        // Docker's exported oci-layout is read-only; validate it without chmod
        // or rewriting. Only the new extracted index is replaced for naming.
        const layoutInfo=JSON.parse(fs.readFileSync(layout+'/oci-layout','utf8'));
        check(layoutInfo.imageLayoutVersion==='1.0.0','TRANSPORT_LAYOUT_VERSION_MISMATCH');
        call('tar',['-cf',archive,'-C',layout,'oci-layout','index.json','blobs'],4194304,180000);
        const status=[];
        // Check existing canonical references on every node before importing.
        for(const node of nodes){
            const present=docker(['exec',node,'ctr','-n','k8s.io','images','ls','-q']).toString().trim().split(/\s+/).includes(plan.reference);
            if(present){
                const r=JSON.parse(docker(['exec',node,'crictl','--runtime-endpoint','unix:///run/containerd/containerd.sock','inspecti',plan.reference]));
                check(r.status?.id===plan.configDigest,'TRANSPORT_EXISTING_REFERENCE_CONFLICT');
            }
            status.push({node,present});
        }
        const name=root.split('/').at(-1),remote='/var/tmp/'+name+'.tar';
        for(const {node,present}of status){
            if(present)continue;
            call('docker',['--host','unix:///var/run/docker.sock','cp',archive,node+':'+remote],4194304,180000);
            call('docker',['--host','unix:///var/run/docker.sock','exec',node,'ctr','-n','k8s.io','images','import',
                '--local','--no-unpack','--label','io.cri-containerd.image=managed',remote],4194304,180000);
        }
        const registered=createKindCacheRegistrar(run).register(plan);
        return {reference:plan.reference,sourceIndex:expected.sourceIndex,configDigest:plan.configDigest,
            nodes:registered.nodes,transportNodes:status.map(s=>({node:s.node,imported:!s.present})),
            archiveDirectory:root,archivesRetained:true,workloadApplied:false};
    }
    return Object.freeze({load});
}
module.exports=Object.freeze({selectExportedImage,createKindImageTransport});
