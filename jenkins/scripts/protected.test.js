'use strict';
const assert = require('node:assert/strict');
const commands = require('./adapters/command-runner');
const {observation} = require('./scan-binding.test');
const {fixture} = require('./registry.test');
const database = {name: 'fixture', clusterId: '8765', databaseFingerprint: '1|' + 'a'.repeat(32)};
const network = '954bf2e489510dd0ebe9a0dc5ac494bd563ae902bbe72e272abf1465c42eb988';

function metadata(op, service, runtime) {
    const id = name => runtime[name].split('|')[0];
    const ports = {backend: {'5000/tcp': null}, frontend: {'3000/tcp': null},
        postgres: {'5432/tcp': null}, nginx: {'80/tcp': [{HostIp: '127.0.0.1', HostPort: '3001'}]}};
    switch (op) {
        case 'DEV_MEMBERS': return Object.keys(runtime).reverse().map(id).join(' ');
        case 'VOLUME_USERS': return id('postgres');
        case 'DATABASE_SNAPSHOT': return 'on|fixture|8765|' + database.databaseFingerprint;
        case 'DEV_TOPOLOGY': return [id(service), 'false', network + ' ', JSON.stringify(ports[service]),
            service === 'postgres' ? 'volume:capstone-dev_postgres_dev_data:/var/lib/postgresql/data:true;' : ''].join('|');
        default: throw new Error('UNEXPECTED_OPERATION');
    }
}

async function suite() {
    let count = 0;
    const args = commands.buildArguments('DATABASE_SNAPSHOT');
    assert.match(args.at(-1), /REPEATABLE READ READ ONLY;[\s\S]+ROLLBACK;/);
    assert.throws(() => commands.buildArguments('DATABASE_SNAPSHOT', {sql:'select 1'}));
    assert.throws(() => commands.buildArguments('DEV_TOPOLOGY', {service:'unknown'}));
    count++;
    const live = fixture(undefined, metadata);
    const result = await live.observer.observeWithRegistry(live.input, live.artifacts,
        {username:'fixture', pat:'fixture'}, database);
    assert.equal(result.pendingEvidence.length, 3);
    assert.equal(result.databaseIdentityVerified, true);
    assert.equal(result.protectedTopologyVerified, true);
    assert.equal(result.deploymentAuthorized, false);
    assert.equal(live.calls.filter(x => x === 'DATABASE_SNAPSHOT').length, 2);
    assert.equal(live.calls.filter(x => x === 'DEV_TOPOLOGY').length, 8);
    assert.ok(!JSON.stringify(result).includes(database.databaseFingerprint));
    count++;
    for (const [operation, modify, error] of [
        ['DATABASE_SNAPSHOT', s => s.replace('8765','9999'), /DATABASE_IDENTITY_DRIFT/],
        ['DATABASE_SNAPSHOT', s => s.replace('on|','off|'), /DATABASE_IDENTITY_DRIFT/],
        ['DATABASE_SNAPSHOT', s => s.replace('1|','0|'), /DATABASE_IDENTITY_DRIFT/],
        ['DATABASE_SNAPSHOT', s => s.replace('fixture','other'), /DATABASE_IDENTITY_DRIFT/],
        ['DEV_MEMBERS', s => s.split(' ').slice(1).join(' '), /MEMBERSHIP/],
        ['VOLUME_USERS', s => s + '\n' + s, /VOLUME_SHARED/],
        ['DEV_TOPOLOGY', s => s.replace('127.0.0.1','0.0.0.0'), /PORT_DRIFT/],
        ['DEV_TOPOLOGY', s => s.replace('false','true'), /TOPOLOGY_DRIFT/],
        ['DEV_TOPOLOGY', s => s.replace('postgres_dev_data','other'), /TOPOLOGY_DRIFT/],
        ['DEV_TOPOLOGY', s => s.replace(network,'bad'), /TOPOLOGY_DRIFT/]
    ]) {
        let reads = 0;
        const f = observation(undefined, undefined, (op, svc, runtime) => {
            const value = metadata(op, svc, runtime);
            if (op === operation && ++reads > (op === 'DEV_TOPOLOGY' ? 4 : 1)) return modify(value);
            return value;
        });
        assert.throws(() => f.observer.observeProtected(f.input, database), error);
        count++;
    }
    return count;
}
module.exports = {suite, database, metadata};
if (require.main === module) suite().then(n => console.log('Protected tests:', n))
    .catch(error => { console.error(error); process.exitCode = 1; });
