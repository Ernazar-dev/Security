import * as forge from 'node-forge';
import * as fs from 'fs';
import * as path from 'path';
import * as os from 'os';

const CA_DIR = path.join(os.homedir(), '.security-copilot', 'ca');
const CA_KEY_FILE  = path.join(CA_DIR, 'ca.key');
const CA_CERT_FILE = path.join(CA_DIR, 'ca.crt');

export interface CertPair {
  key: string;   // PEM
  cert: string;  // PEM
}

// Root CA — generated once, installed in browser
let rootCa: CertPair | null = null;

export function ensureCaDir(): void {
  fs.mkdirSync(CA_DIR, { recursive: true });
}

export function getRootCaPath(): { key: string; cert: string } {
  return { key: CA_KEY_FILE, cert: CA_CERT_FILE };
}

export function generateRootCa(): CertPair {
  ensureCaDir();

  // Check if already exists
  if (fs.existsSync(CA_KEY_FILE) && fs.existsSync(CA_CERT_FILE)) {
    return {
      key:  fs.readFileSync(CA_KEY_FILE,  'utf8'),
      cert: fs.readFileSync(CA_CERT_FILE, 'utf8'),
    };
  }

  // Generate new CA
  const keys = forge.pki.rsa.generateKeyPair(2048);
  const cert = forge.pki.createCertificate();

  cert.publicKey = keys.publicKey;
  cert.serialNumber = '01';
  cert.validity.notBefore = new Date();
  cert.validity.notAfter  = new Date();
  cert.validity.notAfter.setFullYear(cert.validity.notBefore.getFullYear() + 10);

  const attrs = [
    { name: 'commonName',         value: 'SecurityCopilot Root CA' },
    { name: 'organizationName',   value: 'SecurityCopilot' },
    { name: 'organizationalUnitName', value: 'Security Testing' },
    { name: 'countryName',        value: 'UZ' },
  ];

  cert.setSubject(attrs);
  cert.setIssuer(attrs);
  cert.setExtensions([
    { name: 'basicConstraints', cA: true },
    { name: 'keyUsage', keyCertSign: true, cRLSign: true },
    { name: 'subjectKeyIdentifier' },
  ]);

  cert.sign(keys.privateKey, forge.md.sha256.create());

  const pair: CertPair = {
    key:  forge.pki.privateKeyToPem(keys.privateKey),
    cert: forge.pki.certificateToPem(cert),
  };

  fs.writeFileSync(CA_KEY_FILE,  pair.key,  { mode: 0o600 });
  fs.writeFileSync(CA_CERT_FILE, pair.cert, { mode: 0o644 });

  rootCa = pair;
  return pair;
}

// Cache of generated domain certs
const domainCertCache = new Map<string, CertPair>();

export function getCertForDomain(domain: string): CertPair {
  const cached = domainCertCache.get(domain);
  if (cached) return cached;

  const ca = rootCa ?? generateRootCa();

  const caKey  = forge.pki.privateKeyFromPem(ca.key);
  const caCert = forge.pki.certificateFromPem(ca.cert);

  const keys = forge.pki.rsa.generateKeyPair(2048);
  const cert = forge.pki.createCertificate();

  cert.publicKey = keys.publicKey;
  cert.serialNumber = Date.now().toString(16);
  cert.validity.notBefore = new Date();
  cert.validity.notAfter  = new Date();
  cert.validity.notAfter.setFullYear(cert.validity.notBefore.getFullYear() + 2);

  cert.setSubject([
    { name: 'commonName',       value: domain },
    { name: 'organizationName', value: 'SecurityCopilot MITM' },
  ]);
  cert.setIssuer(caCert.subject.attributes);

  cert.setExtensions([
    { name: 'basicConstraints', cA: false },
    {
      name: 'subjectAltName',
      altNames: [
        { type: 2, value: domain },
        { type: 2, value: `*.${domain}` },
      ],
    },
    { name: 'keyUsage', digitalSignature: true, keyEncipherment: true },
    { name: 'extKeyUsage', serverAuth: true },
  ]);

  cert.sign(caKey, forge.md.sha256.create());

  const pair: CertPair = {
    key:  forge.pki.privateKeyToPem(keys.privateKey),
    cert: forge.pki.certificateToPem(cert),
  };

  domainCertCache.set(domain, pair);
  return pair;
}
