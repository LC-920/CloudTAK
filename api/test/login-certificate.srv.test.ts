import test from 'node:test';
import assert from 'node:assert';
import fs from 'node:fs';
import CP from 'node:child_process';
import { DataPackage } from '@tak-ps/node-cot';
import { ZipArchive } from '@archiver/archiver';
import Flight from './flight.js';
import { parsePreferences } from '../stateless/lib/certificate-package.js';

const flight = new Flight();

flight.init({ takserver: true });
flight.takeoff();
flight.user();

const PASSWORD = 'atakatak';

function p12(name: string, password: string, legacy = true): Buffer {
    const out = `/tmp/cloudtak-test-${name}.p12`;
    CP.execFileSync('openssl', [
        'pkcs12', '-export', ...(legacy ? ['-legacy'] : []),
        '-in', `/tmp/cloudtak-test-${name}.cert`,
        '-inkey', `/tmp/cloudtak-test-${name}.key`,
        '-out', out,
        '-passout', `pass:${password}`,
    ]);
    return fs.readFileSync(out);
}

function prefs(user: string, opts: { password?: string } = {}): string {
    return `<?xml version='1.0' encoding='ASCII' standalone='yes'?>
<preferences>
  <preference version="1" name="cot_streams">
    <entry key="count" class="class java.lang.Integer">1</entry>
    <entry key="description0" class="class java.lang.String">Test Server</entry>
    <entry key="enabled0" class="class java.lang.Boolean">true</entry>
    <entry key="connectString0" class="class java.lang.String">localhost:8089:ssl</entry>
    <entry key="caLocation0" class="class java.lang.String">cert/truststore-localhost.p12</entry>
    <entry key="caPassword0" class="class java.lang.String">${PASSWORD}</entry>
    <entry key="certificateLocation0" class="class java.lang.String">/storage/emulated/0/atak/cert/${user}.localhost.p12</entry>
    ${opts.password === undefined ? '' : `<entry key="clientPassword0" class="class java.lang.String">${opts.password}</entry>`}
  </preference>
  <preference version="1" name="com.atakmap.app_preferences">
    <entry key="locationCallsign" class="class java.lang.String">VILKAS-1 &amp; Co</entry>
    <entry key="locationTeam" class="class java.lang.String">cyan</entry>
    <entry key="atakRoleType" class="class java.lang.String">Team Lead</entry>
  </preference>
</preferences>`;
}

async function zip(user: string, opts: { password?: string } = {}): Promise<Buffer> {
    const pkg = new DataPackage(undefined, `${user}-package`);
    await pkg.addFile(Buffer.from(prefs(user, opts)), { name: 'config.pref' });
    // A truststore that is not the client certificate & must be skipped
    await pkg.addFile(fs.readFileSync(`/tmp/cloudtak-test-${user}.cert`), { name: 'truststore-localhost.p12' });
    await pkg.addFile(p12(user, PASSWORD), { name: `${user}.localhost.p12` });
    const out = await pkg.finalize();
    const buffer = fs.readFileSync(out);
    await pkg.destroy();
    return buffer;
}

/**
 * A package as TAK Server's tooling builds it - files under certs/ with a MANIFEST
 * whose zipEntry paths do not match the archive
 */
async function takServerZip(user: string): Promise<Buffer> {
    const manifest = `<MissionPackageManifest version="2">
  <Configuration>
    <Parameter name="uid" value="${user}-uid"/>
    <Parameter name="name" value="${user}"/>
    <Parameter name="onReceiveDelete" value="true"/>
  </Configuration>
  <Contents>
    <Content ignore="false" zipEntry="certs\\config.pref"/>
    <Content ignore="false" zipEntry="certs\\${user}.localhost.p12"/>
    <Content ignore="false" zipEntry="certs\\truststore-localhost.p12"/>
  </Contents>
</MissionPackageManifest>`;

    const archive = new ZipArchive({});
    const chunks: Buffer[] = [];
    archive.on('data', (chunk: Buffer) => chunks.push(chunk));
    const done = new Promise((resolve, reject) => {
        archive.on('end', resolve);
        archive.on('error', reject);
    });

    archive.append(manifest, { name: 'MANIFEST/manifest.xml' });
    archive.append(prefs(user, { password: PASSWORD }), { name: 'certs/config.pref' });
    archive.append(p12(user, PASSWORD), { name: `certs/${user}.localhost.p12` });
    archive.append(fs.readFileSync(`/tmp/cloudtak-test-${user}.cert`), { name: 'certs/truststore-localhost.p12' });
    await archive.finalize();
    await done;

    return Buffer.concat(chunks);
}

async function login(file: Buffer, name: string, password?: string) {
    const body = new FormData();
    body.append('file', new Blob([new Uint8Array(file)]), name);
    if (password !== undefined) body.append('password', password);

    return await flight.fetch('/api/login/certificate', { method: 'POST', body }, false);
}

test('parsePreferences', () => {
    const parsed = parsePreferences(prefs('alpha', { password: PASSWORD }));
    assert.equal(parsed.get('locationCallsign'), 'VILKAS-1 & Co');
    assert.equal(parsed.get('clientPassword0'), PASSWORD);
});

test('POST: api/login/certificate - server not configured', async () => {
    flight.clientCert('alpha', '/CN=alpha');
    const res = await login(p12('alpha', PASSWORD), 'alpha.p12', PASSWORD);
    assert.equal(res.body.status, 400);
    assert.equal(res.body.message, 'Server has not been configured');
});

flight.server('admin@example.com', 'password123');

test('POST: api/login/certificate - Data Package with password in config.pref', async () => {
    flight.clientCert('alpha', '/CN=alpha');

    const res = await login(await zip('alpha', { password: PASSWORD }), 'alpha.zip');
    assert.equal(res.status, 200, JSON.stringify(res.body));
    assert.ok(res.body.token);
    assert.ok(res.body.refresh);
    assert.equal(res.body.email, 'alpha');
    assert.equal(res.body.access, 'user');

    const profile = await flight.config!.models.Profile.from('alpha');
    assert.equal(profile.auth!.cert.trim(), fs.readFileSync('/tmp/cloudtak-test-alpha.cert', 'utf8').trim());

    const configs = await flight.config!.models.ProfileConfig.from('alpha');
    assert.equal(configs['tak::callsign'], 'VILKAS-1 & Co');
    assert.equal(configs['tak::group'], 'Cyan');
    assert.equal(configs['tak::role'], 'Team Lead');

    const me = await flight.fetch('/api/login', { auth: { bearer: res.body.token } }, false);
    assert.equal(me.status, 200, JSON.stringify(me.body));
    assert.equal(me.body.email, 'alpha');
});

test('POST: api/login/certificate - Data Package without password requires one', async () => {
    const res = await login(await zip('alpha'), 'alpha.zip');
    assert.equal(res.status, 400);
    assert.equal(res.body.message, 'Certificate password is required');

    const ok = await login(await zip('alpha'), 'alpha.zip', PASSWORD);
    assert.equal(ok.status, 200, JSON.stringify(ok.body));
    assert.equal(ok.body.email, 'alpha');
});

test('POST: api/login/certificate - TAK Server style package with mismatched MANIFEST', async () => {
    flight.clientCert('charlie', '/CN=charlie');

    const res = await login(await takServerZip('charlie'), 'charlie.zip');
    assert.equal(res.status, 200, JSON.stringify(res.body));
    assert.equal(res.body.email, 'charlie');

    const configs = await flight.config!.models.ProfileConfig.from('charlie');
    assert.equal(configs['tak::callsign'], 'VILKAS-1 & Co');
});

test('POST: api/login/certificate - bare .p12 (modern encryption)', async () => {
    flight.clientCert('bravo', '/CN=bravo/O=TAK');
    const res = await login(p12('bravo', PASSWORD, false), 'bravo.p12', PASSWORD);
    assert.equal(res.status, 200, JSON.stringify(res.body));
    assert.equal(res.body.email, 'bravo');
});

test('POST: api/login/certificate - wrong password', async () => {
    const res = await login(p12('alpha', PASSWORD), 'alpha.p12', 'wrong');
    assert.equal(res.status, 400);
    assert.equal(res.body.message, 'Could not open the certificate - check the password');
});

test('POST: api/login/certificate - certificate not trusted by the TAK Server', async () => {
    CP.execSync(`openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj '/CN=mallory' -keyout /tmp/cloudtak-test-mallory.key -out /tmp/cloudtak-test-mallory.cert 2> /dev/null`);

    const res = await login(p12('mallory', PASSWORD), 'mallory.p12', PASSWORD);
    assert.equal(res.status, 401, JSON.stringify(res.body));

    await assert.rejects(flight.config!.models.Profile.from('mallory'));
});

test('POST: api/login/certificate - disabled user', async () => {
    await flight.config!.models.Profile.commit('alpha', { disabled: true });
    const res = await login(await zip('alpha', { password: PASSWORD }), 'alpha.zip');
    assert.equal(res.status, 403);
    await flight.config!.models.Profile.commit('alpha', { disabled: false });
});

test('POST: api/login/certificate - not multipart', async () => {
    const res = await flight.fetch('/api/login/certificate', { method: 'POST', body: { url: 'x' } }, false);
    assert.equal(res.status, 400);
});

flight.landing();
