import request from 'supertest';
import app from '../../src/api/server';
import { query } from '../../src/db/client';

beforeEach(async () => {
  await query("DELETE FROM users WHERE email LIKE '%@test.com'");
});

afterAll(async () => {
  await query("DELETE FROM users WHERE email LIKE '%@test.com'");
});

describe('POST /api/auth/register', () => {
  it('creates a new user and returns token', async () => {
    const res = await request(app)
      .post('/api/auth/register')
      .send({ email: 'alice@test.com', password: 'securepass123', name: 'Alice' });

    expect(res.status).toBe(201);
    expect(res.body.token).toBeDefined();
    expect(res.body.user.email).toBe('alice@test.com');
    expect(res.body.user.password_hash).toBeUndefined(); // Never exposed
  });

  it('rejects duplicate email', async () => {
    await request(app)
      .post('/api/auth/register')
      .send({ email: 'bob@test.com', password: 'pass12345' });

    const res = await request(app)
      .post('/api/auth/register')
      .send({ email: 'bob@test.com', password: 'anotherpass' });

    expect(res.status).toBe(409);
    expect(res.body.code).toBe('EMAIL_TAKEN');
  });

  it('rejects weak password', async () => {
    const res = await request(app)
      .post('/api/auth/register')
      .send({ email: 'carol@test.com', password: '123' });

    expect(res.status).toBe(400);
  });
});

describe('POST /api/auth/login', () => {
  it('returns token for valid credentials', async () => {
    await request(app)
      .post('/api/auth/register')
      .send({ email: 'dave@test.com', password: 'mypassword99' });

    const res = await request(app)
      .post('/api/auth/login')
      .send({ email: 'dave@test.com', password: 'mypassword99' });

    expect(res.status).toBe(200);
    expect(res.body.token).toBeDefined();
  });

  it('rejects wrong password', async () => {
    await request(app)
      .post('/api/auth/register')
      .send({ email: 'eve@test.com', password: 'correctpass' });

    const res = await request(app)
      .post('/api/auth/login')
      .send({ email: 'eve@test.com', password: 'wrongpass' });

    expect(res.status).toBe(401);
  });
});
