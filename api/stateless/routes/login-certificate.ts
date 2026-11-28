import Err from '@openaddresses/batch-error';
import type { IncomingMessage } from 'node:http';
import { Busboy } from '@fastify/busboy';
import type ConfigStateless from '../config.js';
import Schema from '@openaddresses/batch-schema';
import Provider from '../lib/provider.js';
import UserControl from '../lib/control/user.js';
import { LoginResponse, issueSession } from '../lib/user/session.js';
import { parseCertificatePackage } from '../lib/certificate-package.js';

// Data Packages handed to EUDs are a few KB - leave room for bundled maps & icons
const MAX_UPLOAD = 25 * 1024 * 1024;

type Upload = {
    file?: Buffer;
    password?: string;
};

function readUpload(req: IncomingMessage): Promise<Upload> {
    return new Promise((resolve, reject) => {
        const contentType = req.headers['content-type'];

        if (!contentType || !contentType.startsWith('multipart/form-data')) {
            return reject(new Err(400, null, 'Unsupported Content-Type'));
        }

        const upload: Upload = {};
        const chunks: Buffer[] = [];
        let truncated = false;

        const bb = new Busboy({
            headers: { 'content-type': contentType },
            limits: { files: 1, fields: 4, fileSize: MAX_UPLOAD },
        });

        bb.on('file', (_fieldname, file) => {
            file.on('data', (chunk: Buffer) => chunks.push(chunk));
            file.on('limit', () => { truncated = true; });
            file.on('end', () => { upload.file = Buffer.concat(chunks); });
        }).on('field', (fieldname, value) => {
            if (fieldname === 'password' && value) upload.password = value;
        }).on('finish', () => {
            if (truncated) return reject(new Err(400, null, 'Uploaded file is too large'));
            if (!upload.file || !upload.file.length) return reject(new Err(400, null, 'No certificate file received'));
            resolve(upload);
        }).on('error', (err: Error) => {
            reject(new Err(400, err, 'Could not read upload'));
        });

        req.pipe(bb);
    });
}

export default async function router(schema: Schema, config: ConfigStateless) {
    await schema.post('/login/certificate', {
        security: [],
        name: 'Certificate Login',
        group: 'Login',
        description: `
            Login with a TAK Data Package (.zip) or client certificate (.p12) as issued to ATAK/iTAK/WinTAK users.
            Multipart form with a single file and an optional "password" field - the password defaults to the
            clientPassword in the package's config.pref. The certificate must be accepted by the TAK Server,
            the username is the certificate CN and the callsign, team & role are imported from config.pref
        `,
        body: {
            'multipart/form-data': true,
        },
        res: LoginResponse,
    }, async (req, res) => {
        try {
            const oidc = await config.models.Setting.typedMany({
                'oidc::enabled': false,
                'oidc::enforced': false,
            });

            if (oidc['oidc::enabled'] && oidc['oidc::enforced']) {
                throw new Err(403, null, 'Certificate login is disabled - Please use SSO');
            }

            if (!config.server.auth.key || !config.server.auth.cert || !config.server.webtak) {
                throw new Err(400, null, 'Server has not been configured');
            }

            const upload = await readUpload(req);
            const pkg = await parseCertificatePackage(upload.file!, upload.password);
            const auth = { cert: pkg.cert, key: pkg.key };

            const provider = new Provider(config);

            let profile;
            try {
                profile = await config.models.Profile.from(pkg.username);
            } catch (err) {
                if (!(err instanceof Error && err.message.includes('Item Not Found'))) throw err;
            }

            if (profile?.disabled) throw new Err(403, null, 'User is disabled - Contact your administrator');

            // The TAK Server is the authority on whether the certificate is trusted & not revoked -
            // check it before anything is stored so a rejected certificate never touches a Profile
            try {
                await provider.valid({
                    ...(profile ?? { username: pkg.username, disabled: false }),
                    auth,
                } as Parameters<Provider['valid']>[0]);
            } catch (err) {
                if (err instanceof Err && (err.status === 401 || err.status === 403)) throw err;
                // An untrusted certificate generally fails the TLS handshake outright
                throw new Err(401, err instanceof Error ? err : null, 'Certificate was not accepted by the TAK Server');
            }

            if (profile) {
                profile = await config.models.Profile.commit(pkg.username, {
                    auth,
                    last_login: new Date().toISOString(),
                });

                await provider.profileSync(pkg.username);
            } else {
                profile = await new UserControl(config).generate({
                    username: pkg.username,
                    auth,
                    last_login: new Date().toISOString(),
                });
            }

            const identity: Record<string, string> = {};
            if (pkg.callsign) identity['tak::callsign'] = pkg.callsign;
            if (pkg.group) identity['tak::group'] = pkg.group;
            if (pkg.role) identity['tak::role'] = pkg.role;

            if (Object.keys(identity).length) {
                await config.models.ProfileConfig.commit(pkg.username, identity);
            }

            res.json(await issueSession(config, req, profile));
        } catch (err) {
            Err.respond(err, res);
        }
    });
}
