'use strict';

// Trusted-reader byte consistency review. Not registry authentication, approval
// issuance or deployment. expected comes from protected publisher metadata/logs.
const {reviewProductionRelease}=require('./prod-release');
const {verifyArchivedScan}=require('./scan-evidence');
function reviewReleaseEvidence(releaseBytes,bindingBytes,manifests,reports,expected,now){
    const metadata=reviewProductionRelease(releaseBytes,bindingBytes,manifests,expected,now);
    if(!reports||Object.keys(reports).sort().join('|')!=='backend|frontend')throw Error('RAW_SCAN_INVENTORY_MISMATCH');
    const binding=JSON.parse(bindingBytes),verified={};
    for(const service of ['backend','frontend']){
        const b=binding.images[service];
        verified[service]=verifyArchivedScan(reports[service],{
            image:b.scannedImage,imageId:b.scanImageId||b.configDigest,reportDigest:b.reportDigest});
    }
    return Object.freeze({releaseSha256:metadata.releaseSha256,bindingSha256:metadata.bindingSha256,
        applications:metadata.applications,rawScans:Object.freeze(verified),
        releaseMetadataVerified:true,rawScanBytesVerified:true,deploymentAuthorized:false,
        registryAuthenticationVerified:false});
}
module.exports=Object.freeze({reviewReleaseEvidence});
