import request from 'supertest';
import app from '../../src/api/server';

let authToken: string;
let userId: string;

beforeAll(async () => {
  const res = await request(app)
    .post('/api/auth/register')
    .send({ email: `scan-test-${Date.now()}@test.com`, password: 'testpass99' });

  authToken = res.body.token;
  userId = res.body.user.id;
});

describe('POST /api/scans', () => {
  it('creates a scan and returns 202', async () => {
    const res = await request(app)
      .post('/api/scans')
      .set('Authorization', `Bearer ${authToken}`)
      .send({ targetType: 'url', targetUrl: 'https://example.com' });

    expect(res.status).toBe(202);
    expect(res.body.scan.id).toBeDefined();
    expect(res.body.scan.status).toBe('queued');
  });

  it('rejects invalid URL', async () => {
    const res = await request(app)
      .post('/api/scans')
      .set('Authorization', `Bearer ${authToken}`)
      .send({ targetType: 'url', targetUrl: 'not-a-url' });

    expect(res.status).toBe(400);
  });

  it('requires authentication', async () => {
    const res = await request(app)
      .post('/api/scans')
      .send({ targetType: 'url', targetUrl: 'https://example.com' });

    expect(res.status).toBe(401);
  });
});

describe('GET /api/scans', () => {
  it('returns user scans with pagination', async () => {
    const res = await request(app)
      .get('/api/scans')
      .set('Authorization', `Bearer ${authToken}`);

    expect(res.status).toBe(200);
    expect(Array.isArray(res.body.scans)).toBe(true);
    expect(typeof res.body.total).toBe('number');
  });
});

describe('GET /api/scans/:id', () => {
  it('returns scan by id', async () => {
    // First create a scan
    const createRes = await request(app)
      .post('/api/scans')
      .set('Authorization', `Bearer ${authToken}`)
      .send({ targetType: 'url', targetUrl: 'https://example.com' });

    const scanId = createRes.body.scan.id;

    const res = await request(app)
      .get(`/api/scans/${scanId}`)
      .set('Authorization', `Bearer ${authToken}`);

    expect(res.status).toBe(200);
    expect(res.body.id).toBe(scanId);
  });

  it('returns 404 for unknown scan', async () => {
    const res = await request(app)
      .get('/api/scans/00000000-0000-0000-0000-000000000000')
      .set('Authorization', `Bearer ${authToken}`);

    expect(res.status).toBe(404);
  });

  it('cannot access another user scan', async () => {
    // Create scan as user 1
    const createRes = await request(app)
      .post('/api/scans')
      .set('Authorization', `Bearer ${authToken}`)
      .send({ targetType: 'url', targetUrl: 'https://example.com' });

    const scanId = createRes.body.scan.id;

    // Try to access as user 2
    const user2Res = await request(app)
      .post('/api/auth/register')
      .send({ email: `other-${Date.now()}@test.com`, password: 'otherpass99' });

    const res = await request(app)
      .get(`/api/scans/${scanId}`)
      .set('Authorization', `Bearer ${user2Res.body.token}`);

    expect(res.status).toBe(404); // Not 403 — don't reveal scan exists
  });
});
