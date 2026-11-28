import path from 'node:path';
import { readdir, readFile } from 'node:fs/promises';
import { spawn } from 'node:child_process';
import { X509Certificate, createPrivateKey } from 'node:crypto';
import Err from '@openaddresses/batch-error';
import xmljs from 'xml-js';
import { DataPackage } from '@tak-ps/node-cot';
import { TAKGroup, TAKRole } from '@tak-ps/node-tak/lib/api/types';

/**
 * Login with a TAK Data Package (as distributed to ATAK/iTAK/WinTAK users)
 * or a bare PKCS#12 client certificate
 *
 * The package's config.pref names the client certificate and its password
 * and carries the identity the EUD should present (callsign, team & role)
 */

export type CertificatePackage = {
    cert: string;
    key: string;
    username: string;
    callsign?: string;
    group?: TAKGroup;
    role?: TAKRole;
};

type Preferences = Map<string, string>;

/**
 * Flatten every <entry key="...">value</entry> of an ATAK config.pref
 * Entries in later <preference/> blocks win, cot_streams is per-connection
 * (certificateLocation0) while app_preferences holds the defaults (certificateLocation)
 */
export function parsePreferences(xml: string): Preferences {
    const prefs: Preferences = new Map();

    const doc = xmljs.xml2js(xml, { compact: false }) as xmljs.Element;

    const walk = (el: xmljs.Element) => {
        if (el.name === 'entry' && el.attributes && typeof el.attributes.key === 'string') {
            const text = (el.elements || [])
                .filter((child) => child.type === 'text' || child.type === 'cdata')
                .map((child) => String(child.text ?? child.cdata ?? ''))
                .join('')
                .trim();

            prefs.set(el.attributes.key, text);
        }

        for (const child of el.elements || []) walk(child);
    };

    walk(doc);

    return prefs;
}

function pref(prefs: Preferences, ...keys: string[]): string | undefined {
    for (const key of keys) {
        const value = prefs.get(key);
        if (value) return value;
    }

    return undefined;
}

function openssl(args: string[], input: Buffer, password: string): Promise<{ code: number | null; stdout: string }> {
    return new Promise((resolve, reject) => {
        // The PKCS#12 is read from stdin & the password from the environment so neither touches
        // the disk or shows up in the process list
        const child = spawn('openssl', [...args, '-passin', 'env:CLOUDTAK_P12_PASSWORD'], {
            env: { ...process.env, CLOUDTAK_P12_PASSWORD: password },
            stdio: ['pipe', 'pipe', 'ignore'],
        });

        const out: Buffer[] = [];
        child.stdout.on('data', (chunk: Buffer) => out.push(chunk));
        child.on('error', reject);
        child.on('close', (code) => resolve({ code, stdout: Buffer.concat(out).toString('utf8') }));

        child.stdin.on('error', () => { /* openssl exits early on a bad password */ });
        child.stdin.end(input);
    });
}

async function pkcs12(args: string[], p12: Buffer, password: string): Promise<string> {
    // TAK Server's makeCert.sh produces PKCS#12 files with legacy (RC2/3DES) encryption
    for (const legacy of [[], ['-legacy']]) {
        const res = await openssl(['pkcs12', ...legacy, ...args], p12, password);
        if (res.code === 0 && res.stdout.includes('-----BEGIN')) return res.stdout;
    }

    throw new Err(400, null, 'Could not open the certificate - check the password');
}

function pemBlocks(pem: string, label: RegExp): string[] {
    const blocks = pem.match(/-----BEGIN ([A-Z ]+)-----[\s\S]+?-----END \1-----/g) || [];
    return blocks.filter((block) => label.test(block.split('\n')[0]));
}

/**
 * Extract the client certificate and its private key from a PKCS#12 file
 */
export async function extractP12(p12: Buffer, password: string): Promise<{ cert: string; key: string }> {
    const keys = pemBlocks(await pkcs12(['-nocerts', '-nodes'], p12, password), /PRIVATE KEY/);
    const certs = pemBlocks(await pkcs12(['-nokeys', '-clcerts'], p12, password), /CERTIFICATE/);

    if (!keys.length) throw new Err(400, null, 'Certificate file does not contain a private key');
    if (!certs.length) throw new Err(400, null, 'Certificate file does not contain a client certificate');

    const key = createPrivateKey(keys[0]);
    const cert = certs.find((pem) => new X509Certificate(pem).checkPrivateKey(key));

    if (!cert) throw new Err(400, null, 'Certificate does not match its private key');

    return {
        cert: cert.trim() + '\n',
        key: key.export({ type: 'pkcs8', format: 'pem' }).toString(),
    };
}

/**
 * TAK Server uses the CN of a client certificate as the username
 */
export function certificateUsername(cert: string): string {
    const x509 = new X509Certificate(cert);
    const cn = x509.subject.split('\n').find((line) => line.startsWith('CN='));
    const username = cn ? cn.slice(3).trim() : '';

    if (!username) throw new Err(400, null, 'Certificate does not have a Common Name');

    return username;
}

/**
 * Reject certificates that are expired or not yet valid - whether the certificate
 * is trusted & not revoked is left to the TAK Server (see Provider.valid)
 */
export function assertCertificate(cert: string, now = Date.now()): void {
    const x509 = new X509Certificate(cert);

    if (Date.parse(x509.validTo) < now) throw new Err(401, null, 'Certificate has expired');
    if (Date.parse(x509.validFrom) > now) throw new Err(401, null, 'Certificate is not yet valid');
}

function enumValue<T extends Record<string, string>>(values: T, value?: string): T[keyof T] | undefined {
    if (!value) return undefined;
    return Object.values(values).find((v) => v.toLowerCase() === value.trim().toLowerCase()) as T[keyof T] | undefined;
}

function isZip(buffer: Buffer): boolean {
    return buffer.length > 4 && buffer[0] === 0x50 && buffer[1] === 0x4B;
}

/**
 * Parse an uploaded Data Package (.zip) or PKCS#12 (.p12/.pfx)
 *
 * @param upload   File contents
 * @param password Certificate password - optional for Data Packages that include it in config.pref
 */
export async function parseCertificatePackage(upload: Buffer, password?: string): Promise<CertificatePackage> {
    let p12: Buffer;
    let prefs: Preferences = new Map();

    if (isZip(upload)) {
        let pkg: DataPackage;
        try {
            pkg = await DataPackage.parse(upload, { strict: false, name: 'certificate.zip' });
        } catch (err) {
            throw new Err(400, err instanceof Error ? err : null, 'Could not read the Data Package');
        }

        try {
            // Read the extracted archive directly - packages built by TAK Server & third party
            // tools often have a MANIFEST whose zipEntry paths do not match the archive
            const raw = path.join(pkg.path, 'raw');
            const files = (await readdir(raw, { recursive: true, withFileTypes: true }))
                .filter((entry) => entry.isFile())
                .map((entry) => path.relative(raw, path.join(entry.parentPath, entry.name)));
            const read = (file: string) => readFile(path.join(raw, file));

            const prefFile = files.find((file) => path.extname(file).toLowerCase() === '.pref');
            if (prefFile) prefs = parsePreferences((await read(prefFile)).toString('utf8'));

            const p12s = files.filter((file) => /\.(p12|pfx)$/i.test(file));

            // config.pref holds an on-device path, match it to the package contents by filename
            const location = pref(prefs, 'certificateLocation0', 'certificateLocation');
            let certFile = location
                ? p12s.find((file) => path.basename(file) === path.basename(location.replace(/\\/g, '/')))
                : undefined;

            const truststore = pref(prefs, 'caLocation0', 'caLocation');
            const candidates = p12s.filter((file) => !truststore || path.basename(file) !== path.basename(truststore.replace(/\\/g, '/')));
            if (!certFile) certFile = candidates.find((file) => !/truststore/i.test(path.basename(file))) || candidates[0];

            if (!certFile) throw new Err(400, null, 'Data Package does not contain a client certificate');

            p12 = await read(certFile);
        } finally {
            await pkg.destroy();
        }

        password = password || pref(prefs, 'clientPassword0', 'clientPassword');
    } else {
        p12 = upload;
    }

    if (!password) throw new Err(400, null, 'Certificate password is required');

    const { cert, key } = await extractP12(p12, password);

    assertCertificate(cert);

    return {
        cert,
        key,
        username: certificateUsername(cert),
        callsign: pref(prefs, 'locationCallsign'),
        group: enumValue(TAKGroup, pref(prefs, 'locationTeam')),
        role: enumValue(TAKRole, pref(prefs, 'atakRoleType')),
    };
}
