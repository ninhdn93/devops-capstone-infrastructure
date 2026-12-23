'use strict';
const assert=require('node:assert/strict');
const {createHash}=require('node:crypto');
const {selectExportedImage}=require('./adapters/kind-image-transport');
const sha=b=>'sha256:'+createHash('sha256').update(b).digest('hex');
const bytes=x=>Buffer.from(JSON.stringify(x));
let passed=0;
function test(name,fn){fn();passed++;console.log('PASS',name);}
function fixture(){
 const config=bytes({os:'linux',architecture:'amd64'});
 const manifest=bytes({schemaVersion:2,mediaType:'application/vnd.oci.image.manifest.v1+json',
  config:{digest:sha(config),size:config.length,mediaType:'application/vnd.oci.image.config.v1+json'},
  layers:[{digest:'sha256:'+'c'.repeat(64),size:100,mediaType:'application/vnd.oci.image.layer.v1.tar+gzip'}]});
 const descriptor={digest:sha(manifest),size:manifest.length,platform:{os:'linux',architecture:'amd64'}};
 const index=bytes({schemaVersion:2,mediaType:'application/vnd.oci.image.index.v1+json',manifests:[descriptor]});
 return {index,manifest,config,descriptor,expected:{sourceIndex:sha(index),reference:'ghcr.io/ninhdn93/capstone-backend@'+sha(manifest),configDigest:sha(config)}};
}
test('Exact scan index selects canonical platform bytes',()=>{const f=fixture(),p=selectExportedImage(f.index,f.manifest,f.config,f.expected);assert.equal(p.manifestDigest,f.descriptor.digest);assert.equal(p.configDigest,f.expected.configDigest);});
test('Different source index cannot be substituted',()=>{const f=fixture();assert.throws(()=>selectExportedImage(Buffer.from('{}'),f.manifest,f.config,f.expected),{message:'TRANSPORT_SOURCE_INDEX_MISMATCH'});});
test('Platform digest must match expected release reference',()=>{const f=fixture();assert.throws(()=>selectExportedImage(f.index,f.manifest,f.config,{...f.expected,reference:'ghcr.io/ninhdn93/capstone-backend@sha256:'+'b'.repeat(64)}),{message:'TRANSPORT_PLATFORM_MANIFEST_MISMATCH'});});
test('Ambiguous platform descriptors rejected',()=>{const f=fixture(),index=bytes({schemaVersion:2,mediaType:'application/vnd.oci.image.index.v1+json',manifests:[f.descriptor,f.descriptor]});assert.throws(()=>selectExportedImage(index,f.manifest,f.config,{...f.expected,sourceIndex:sha(index)}),{message:'TRANSPORT_PLATFORM_MANIFEST_MISMATCH'});});
test('Incorrect manifest descriptor size rejected',()=>{const f=fixture(),index=bytes({schemaVersion:2,mediaType:'application/vnd.oci.image.index.v1+json',manifests:[{...f.descriptor,size:1}]});assert.throws(()=>selectExportedImage(index,f.manifest,f.config,{...f.expected,sourceIndex:sha(index)}),{message:'TRANSPORT_PLATFORM_MANIFEST_MISMATCH'});});
test('Wrong config bytes remain rejected',()=>{const f=fixture();assert.throws(()=>selectExportedImage(f.index,f.manifest,Buffer.from('{}'),f.expected),{message:'CACHE_BYTES_MISMATCH'});});
test('An exact source index reference keeps its original index digest',()=>{const f=fixture(),p=selectExportedImage(f.index,f.manifest,f.config,{...f.expected,reference:'docker.io/library/capstone-nginx@'+f.expected.sourceIndex});assert.equal(p.manifestDigest,f.expected.sourceIndex);assert.equal(p.additionalDescriptors[0],f.descriptor.digest);assert.equal(p.descriptorMediaType,'application/vnd.oci.image.index.v1+json');});
console.log('KIND_IMAGE_TRANSPORT_TESTS='+passed+'/7 (synthetic; no deployment)');
