
jest.mock('../../../src/db/client', () => ({
  query: jest.fn(),
}));

process.env.JWT_SECRET = 'test-secret-minimum-32-chars-for-testing!!';

import { query } from '../../../src/db/client';
import {
  RefreshTokenModel,
  PasswordResetModel,
  LoginAttemptModel,
  AuditLog,
} from '../../../src/db/models/authToken';

const mockQuery = query as jest.MockedFunction<typeof query>;

describe('RefreshTokenModel', () => {
  beforeEach(() => jest.clearAllMocks());

  test('Token yaratish — DB ga yoziladi va token qaytariladi', async () => {
    mockQuery.mockResolvedValue([]);

    const token = await RefreshTokenModel.create('user-123', 30, {
      ip: '1.2.3.4',
      userAgent: 'Mozilla/5.0',
    });

    expect(token).toBeDefined();
    expect(typeof token).toBe('string');
    expect(token.length).toBeGreaterThan(30);

    // INSERT chaqirilganmi?
    expect(mockQuery).toHaveBeenCalledWith(
      expect.stringContaining('INSERT INTO refresh_tokens'),
      expect.arrayContaining(['user-123'])
    );
  });

  test('Yaroqli token tekshiruvi — userId qaytaradi', async () => {
    const futureDate = new Date(Date.now() + 86400000); // 24 soat keyingi
    mockQuery.mockResolvedValue([{
      id:         'token-uuid-123',
      user_id:    'user-abc',
      expires_at: futureDate,
      revoked_at: null,
    }]);

    const result = await RefreshTokenModel.verify('any-token-value');

    expect(result).not.toBeNull();
    expect(result!.userId).toBe('user-abc');
    expect(result!.tokenId).toBe('token-uuid-123');
  });

  test('Bekor qilingan token — null qaytaradi', async () => {
    mockQuery.mockResolvedValue([{
      id:         'token-uuid',
      user_id:    'user-abc',
      expires_at: new Date(Date.now() + 86400000),
      revoked_at: new Date(), // bekor qilingan
    }]);

    const result = await RefreshTokenModel.verify('revoked-token');
    expect(result).toBeNull();
  });

  test('Muddati o\'tgan token — null qaytaradi', async () => {
    mockQuery.mockResolvedValue([{
      id:         'token-uuid',
      user_id:    'user-abc',
      expires_at: new Date(Date.now() - 1000), // o'tib ketgan
      revoked_at: null,
    }]);

    const result = await RefreshTokenModel.verify('expired-token');
    expect(result).toBeNull();
  });

  test('Topilmagan token — null qaytaradi', async () => {
    mockQuery.mockResolvedValue([]); // bo'sh natija

    const result = await RefreshTokenModel.verify('nonexistent-token');
    expect(result).toBeNull();
  });

  test('Revoke — UPDATE so\'rovi yuboriladi', async () => {
    mockQuery.mockResolvedValue([]);
    await RefreshTokenModel.revoke('some-token');

    expect(mockQuery).toHaveBeenCalledWith(
      expect.stringContaining('UPDATE refresh_tokens'),
      expect.any(Array)
    );
  });

  test('RevokeAll — userId bo\'yicha barcha tokenlar bekor', async () => {
    mockQuery.mockResolvedValue([]);
    await RefreshTokenModel.revokeAll('user-xyz');

    expect(mockQuery).toHaveBeenCalledWith(
      expect.stringContaining('UPDATE refresh_tokens'),
      expect.arrayContaining(['user-xyz'])
    );
  });
});

describe('PasswordResetModel', () => {
  beforeEach(() => jest.clearAllMocks());

  test('Token yaratish — eski tokenlar bekor qilinadi, yangi yaratiladi', async () => {
    mockQuery.mockResolvedValue([]);

    const token = await PasswordResetModel.create('user-123', '1.2.3.4');

    expect(typeof token).toBe('string');
    expect(token.length).toBeGreaterThan(20);

    // Avval eski tokenlar bekor qilinadi
    const calls = mockQuery.mock.calls;
    expect(calls[0][0]).toContain('UPDATE password_reset_tokens');
    expect(calls[1][0]).toContain('INSERT INTO password_reset_tokens');
  });

  test('Yaroqli token — userId qaytaradi', async () => {
    mockQuery.mockResolvedValue([{
      id:         'reset-token-id',
      user_id:    'user-999',
      expires_at: new Date(Date.now() + 3600000),
      used_at:    null,
    }]);

    const result = await PasswordResetModel.verify('valid-reset-token');
    expect(result!.userId).toBe('user-999');
    expect(result!.tokenId).toBe('reset-token-id');
  });

  test('Ishlatilgan token — null qaytaradi', async () => {
    mockQuery.mockResolvedValue([{
      id:         'used-token',
      user_id:    'user-999',
      expires_at: new Date(Date.now() + 3600000),
      used_at:    new Date(), // ishlatilgan
    }]);

    const result = await PasswordResetModel.verify('used-token');
    expect(result).toBeNull();
  });

  test('markUsed — UPDATE chaqiriladi', async () => {
    mockQuery.mockResolvedValue([]);
    await PasswordResetModel.markUsed('token-id-abc');

    expect(mockQuery).toHaveBeenCalledWith(
      expect.stringContaining('UPDATE password_reset_tokens SET used_at'),
      ['token-id-abc']
    );
  });
});

describe('LoginAttemptModel', () => {
  beforeEach(() => jest.clearAllMocks());

  test('Muvaffaqiyatli login — counter reset', async () => {
    mockQuery.mockResolvedValue([]);
    await LoginAttemptModel.record('user@test.uz', '1.2.3.4', true);

    const calls = mockQuery.mock.calls;
    // INSERT attempt
    expect(calls[0][0]).toContain('INSERT INTO login_attempts');
    // UPDATE users — reset
    expect(calls[1][0]).toContain('failed_login_count = 0');
  });

  test('Muvaffaqiyatsiz login — counter oshadi', async () => {
    mockQuery.mockResolvedValue([]);
    await LoginAttemptModel.record('user@test.uz', '1.2.3.4', false);

    const calls = mockQuery.mock.calls;
    expect(calls[1][0]).toContain('failed_login_count = failed_login_count + 1');
  });

  test('Bloklangan user — blocked: true qaytaradi', async () => {
    mockQuery
      .mockResolvedValueOnce([{
        locked_until:        new Date(Date.now() + 900000), // 15 daqiqa keyingi
        failed_login_count:  5,
      }]) // users jadvalidan
      .mockResolvedValueOnce([{ count: '2' }]); // IP hisobi

    const result = await LoginAttemptModel.isBlocked('locked@test.uz', '1.2.3.4');
    expect(result.blocked).toBe(true);
    expect(result.unlocksAt).toBeDefined();
  });

  test('Bloqlanmagan user — blocked: false qaytaradi', async () => {
    mockQuery
      .mockResolvedValueOnce([{ locked_until: null, failed_login_count: 2 }])
      .mockResolvedValueOnce([{ count: '1' }]);

    const result = await LoginAttemptModel.isBlocked('ok@test.uz', '1.2.3.4');
    expect(result.blocked).toBe(false);
  });
});

describe('AuditLog', () => {
  beforeEach(() => jest.clearAllMocks());

  test('Yozish — INSERT chaqiriladi', async () => {
    mockQuery.mockResolvedValue([]);

    await AuditLog.write('login', 'user-123', {
      ip: '1.2.3.4',
      resource: 'user:user-123',
    });

    expect(mockQuery).toHaveBeenCalledWith(
      expect.stringContaining('INSERT INTO audit_logs'),
      expect.arrayContaining(['login', 'user:user-123'])
    );
  });

  test('DB xatosi bo\'lsa — xato otilib ketmaydi', async () => {
    mockQuery.mockRejectedValue(new Error('DB connection failed'));

    // Xato otilmasligi kerak — audit log asosiy oqimni to'xtatmasin
    await expect(AuditLog.write('login', 'user-123')).resolves.toBeUndefined();
  });
});
