'use strict';
const assert=require('node:assert/strict');
const {fixture}=require('./registry.test');
const {bind,verifyBinding,indexManifest}=require('./scan-binding');
const {sha256Bytes}=require('./adapters/contracts');
function suite(){
    const f=fixture(),r=JSON.parse(f.artifacts.releaseBytes),proof=JSON.parse(f.artifacts.bindingBytes);
    const context={JOB_NAME:r.jobName,BUILD_NUMBER:r.buildNumber,BUILD_URL:r.buildUrl,
        BACKEND_GIT_SHA:r.images.backend.gitSha,FRONTEND_GIT_SHA:r.images.frontend.gitSha};
    function summaries(){
        const out={};
        for(const name of ['backend','frontend']){
            const index=Buffer.from(JSON.stringify({schemaVersion:2,
                mediaType:'application/vnd.oci.image.index.v1+json',manifests:[
                    {digest:r.images[name].digest,platform:{os:'linux',architecture:'amd64'}},
                    {digest:'sha256:'+'9'.repeat(64),platform:{os:'unknown',architecture:'unknown'}}
                ]}));
            out[name]={image:proof.images[name].scannedImage,reportDigest:proof.images[name].reportDigest,
                imageId:'sha256:'+sha256Bytes(index),sourceIndex:index.toString('base64')};
        }
        return out;
    }
    let count=0;
    const s=summaries();
    const result=bind(f.artifacts.releaseBytes,f.evidence.manifests,s,context);
    assert.equal(result.images.backend.scanImageId,s.backend.imageId);
    assert.notEqual(s.backend.imageId,r.images.backend.configDigest);
    verifyBinding(f.artifacts.releaseBytes,Buffer.from(JSON.stringify(result,null,2)+'\n'),
        f.evidence.manifests,context);
    count++;
    for(const [mutate,code] of [
        [x=>delete x.backend.sourceIndex,/SCAN_CONFIG_MISMATCH/],
        [x=>x.backend.sourceIndex=x.frontend.sourceIndex,/SCAN_INDEX_DIGEST_MISMATCH/],
        [x=>x.backend.imageId=r.images.backend.configDigest,/SCAN_INDEX_DIGEST_MISMATCH/],
        [x=>x.backend.sourceIndex+='!',/SCAN_INDEX_DIGEST_MISMATCH/]
    ]){const x=summaries();mutate(x);assert.throws(()=>bind(f.artifacts.releaseBytes,f.evidence.manifests,x,context),code);count++;}
    for(const mode of ['wrong-manifest','duplicate-platform','wrong-platform']){
        const x=summaries(),index=JSON.parse(Buffer.from(x.backend.sourceIndex,'base64'));
        if(mode==='wrong-manifest')index.manifests[0].digest='sha256:'+'1'.repeat(64);
        if(mode==='duplicate-platform')index.manifests.push(index.manifests[0]);
        if(mode==='wrong-platform')index.manifests[0].platform.architecture='arm64';
        const raw=Buffer.from(JSON.stringify(index));
        x.backend.sourceIndex=raw.toString('base64');x.backend.imageId='sha256:'+sha256Bytes(raw);
        assert.throws(()=>bind(f.artifacts.releaseBytes,f.evidence.manifests,x,context),
            mode==='wrong-manifest'?/SCAN_PLATFORM_MANIFEST_MISMATCH/:/AMBIGUOUS_SCAN_PLATFORM/);
        count++;
    }
    assert.equal(indexManifest(s.backend),r.images.backend.digest);count++;
    return count;
}
module.exports=suite;
if(require.main===module)console.log('Scan index tests:',suite());
