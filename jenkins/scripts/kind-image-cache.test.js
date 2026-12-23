'use strict';
const assert=require('node:assert/strict');
const {createHash}=require('node:crypto');
const {planCachedImage,createKindCacheRegistrar}=require('./adapters/kind-image-cache');
const sha=b=>'sha256:'+createHash('sha256').update(b).digest('hex');
const encode=v=>Buffer.from(JSON.stringify(v));
let passed=0;
function test(name,fn){fn();passed++;console.log('PASS',name);}
function fixture(){
    const config=encode({os:'linux',architecture:'amd64'}),layer='sha256:'+'c'.repeat(64);
    const manifest=encode({schemaVersion:2,mediaType:'application/vnd.oci.image.manifest.v1+json',
        config:{mediaType:'application/vnd.oci.image.config.v1+json',digest:sha(config),size:config.length},
        layers:[{mediaType:'application/vnd.oci.image.layer.v1.tar+gzip',digest:layer,size:100}]});
    const expected={reference:'ghcr.io/ninhdn93/capstone-backend@'+sha(manifest),configDigest:sha(config)};
    return {config,manifest,expected,layer};
}
function transport(f,{existing=false,missingLayer=false,corrupt=false,wrongEngine=false}={}){
    const calls=[],registered=new Set();
    const run=(cmd,args,options)=>{
        assert.equal(cmd,'docker');assert.equal(options.shell,false);
        assert.ok(!args.some(a=>['pull','push','delete','remove','rm','apply'].includes(a)));calls.push(args);
        let out='';const node=args[3];
        if(args[2]==='info')out=wrongEngine?'other':'252d5696-645c-4659-856d-8e42b4e849b4';
        else if(args.includes('content')&&args.includes('get')){
            const d=args.at(-1);out=d===sha(f.manifest)?(corrupt?Buffer.from('{}'):f.manifest):f.config;
        }else if(args.includes('content'))out=missingLayer?'':f.layer;
        else if(args.includes('inspecti'))out=JSON.stringify({status:{id:f.expected.configDigest}});
        else if(args.includes('import')){
            assert.ok(Buffer.isBuffer(options.input));assert.equal(options.input.length%512,0);
            assert.ok(options.input.includes('oci-layout'));assert.ok(options.input.includes(f.expected.reference));
            assert.ok(args.includes('--local')&&args.includes('--no-unpack'));registered.add(args[4]);
        }else if(args.includes('images'))out=(existing||registered.has(node))?f.expected.reference:'';
        else throw Error('Unexpected fixture command');
        return {status:0,signal:null,stdout:Buffer.isBuffer(out)?out:Buffer.from(out),stderr:Buffer.alloc(0)};
    };
    return {calls,run};
}
test('Exact bytes create immutable copy-on-read OCI metadata archive',()=>{
    const f=fixture(),p=planCachedImage(f.manifest,f.config,f.expected),a=p.archive();
    assert.equal(p.registrationAuthorized,false);assert.equal(p.workloadApplied,false);assert.equal(sha(a),p.archiveSha256);
    a.fill(0);assert.equal(sha(p.archive()),p.archiveSha256);assert.ok(Object.isFrozen(p));
});
test('Mutable reference rejected',()=>{const f=fixture();assert.throws(()=>planCachedImage(f.manifest,f.config,{...f.expected,reference:'ghcr.io/ninhdn93/capstone-backend:latest'}),{message:'INVALID_CACHE_REFERENCE'});});
test('Foreign repository rejected',()=>{const f=fixture();assert.throws(()=>planCachedImage(f.manifest,f.config,{...f.expected,reference:f.expected.reference.replace('ninhdn93','foreign')}),{message:'INVALID_CACHE_REFERENCE'});});
test('Mismatched manifest bytes rejected',()=>{const f=fixture();assert.throws(()=>planCachedImage(Buffer.from('{}'),f.config,f.expected),{message:'CACHE_BYTES_MISMATCH'});});
test('Mismatched config bytes rejected',()=>{const f=fixture();assert.throws(()=>planCachedImage(f.manifest,Buffer.from('{}'),f.expected),{message:'CACHE_BYTES_MISMATCH'});});
test('Index cannot masquerade as a platform manifest',()=>{
    const f=fixture(),m=encode({schemaVersion:2,mediaType:'application/vnd.oci.image.index.v1+json',manifests:[]});
    assert.throws(()=>planCachedImage(m,f.config,{...f.expected,reference:'ghcr.io/ninhdn93/capstone-backend@'+sha(m)}),{message:'CACHE_MANIFEST_MISMATCH'});
});
test('Forged plans cause no transport calls',()=>{const t=transport(fixture());assert.throws(()=>createKindCacheRegistrar(t.run).register({}),{message:'VALIDATED_CACHE_PLAN_REQUIRED'});assert.equal(t.calls.length,0);});
test('Wrong engine prevents any node operation',()=>{const f=fixture(),t=transport(f,{wrongEngine:true});assert.throws(()=>createKindCacheRegistrar(t.run).register(planCachedImage(f.manifest,f.config,f.expected)),{message:'CACHE_ENGINE_MISMATCH'});assert.equal(t.calls.length,1);});
test('Missing layer blocks all metadata imports',()=>{const f=fixture(),t=transport(f,{missingLayer:true});assert.throws(()=>createKindCacheRegistrar(t.run).register(planCachedImage(f.manifest,f.config,f.expected)),{message:'CACHE_NODE_LAYER_MISSING'});assert.ok(!t.calls.some(a=>a.includes('import')));});
test('Node content corruption blocks all metadata imports',()=>{const f=fixture(),t=transport(f,{corrupt:true});assert.throws(()=>createKindCacheRegistrar(t.run).register(planCachedImage(f.manifest,f.config,f.expected)),{message:'CACHE_NODE_CONTENT_MISMATCH'});assert.ok(!t.calls.some(a=>a.includes('import')));});
test('New exact references registered and verified on three nodes',()=>{const f=fixture(),t=transport(f),r=createKindCacheRegistrar(t.run).register(planCachedImage(f.manifest,f.config,f.expected));assert.equal(r.nodes.length,3);assert.ok(r.nodes.every(n=>n.alreadyRegistered===false));assert.equal(t.calls.filter(a=>a.includes('import')).length,3);assert.equal(r.workloadApplied,false);});
test('Existing exact references verified without import',()=>{const f=fixture(),t=transport(f,{existing:true}),r=createKindCacheRegistrar(t.run).register(planCachedImage(f.manifest,f.config,f.expected));assert.ok(r.nodes.every(n=>n.alreadyRegistered));assert.ok(!t.calls.some(a=>a.includes('import')));});
console.log('KIND_IMAGE_CACHE_TESTS='+passed+'/12 (synthetic; no deployment)');
