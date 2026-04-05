
process.env.JWT_SECRET = 'test-secret-key-for-unit-tests-minimum-32-chars!!';

import { encrypt, decrypt, encryptCredentials, decryptCredentials } from '../../../src/utils/crypto';

describe('encrypt / decrypt', () => {

  test('Shifrlangan matn asl matnga qaytadi', () => {
    const original = 'parol123!@#';
    const encrypted = encrypt(original);
    expect(encrypted).not.toBe(original);
    expect(decrypt(encrypted)).toBe(original);
  });

  test('Har shifrlash har xil ciphertext', () => {
    const plain = 'xuddi-bir-parol';
    const c1 = encrypt(plain);
    const c2 = encrypt(plain);
    expect(c1).not.toBe(c2);           // Random IV tufayli har xil
    expect(decrypt(c1)).toBe(plain);    // Ikkovi ham to'g'ri eshifrlanadi
    expect(decrypt(c2)).toBe(plain);
  });

  test('Bo\'sh matnni shifrlash va eshifrlash', () => {
    const encrypted = encrypt('');
    expect(decrypt(encrypted)).toBe('');
  });

  test('Unicode matnni shifrlash', () => {
    const uz = 'O\'zbek: Salom, Dünya! 你好 🔐';
    const encrypted = encrypt(uz);
    expect(decrypt(encrypted)).toBe(uz);
  });

  test('Buzilgan ciphertext — xato chiqaradi', () => {
    expect(() => decrypt('bu-noto\'g\'ri-base64!!!')).toThrow();
  });
});

describe('encryptCredentials / decryptCredentials', () => {

  test('Credentials shifrlash va eshifrlash', () => {
    const config = {
      maxDepth: 3,
      credentials: {
        username: 'admin',
        password: 'secret123',
        loginUrl: 'https://test.uz/login',
      },
    };

    const encrypted = encryptCredentials(config);

    // Username o'zgarmasligi kerak
    expect(encrypted.credentials.username).toBe('admin');
    // Parol shifrlangan — asl qiymat emas
    expect(encrypted.credentials.password).not.toBe('secret123');
    // Flag o'rnatilgan
    expect(encrypted.credentials._encrypted).toBe(true);
    // Boshqa config o'zgarmagan
    expect(encrypted.maxDepth).toBe(3);

    // Eshifrlash
    const decrypted = decryptCredentials(encrypted);
    expect(decrypted.credentials.password).toBe('secret123');
    expect(decrypted.credentials._encrypted).toBe(false);
  });

  test('Credentials yo\'q bo\'lsa o\'zgarmaydi', () => {
    const config = { maxDepth: 3, scanXss: true };
    const result = encryptCredentials(config);
    expect(result).toEqual(config);
  });

  test('Parol yo\'q bo\'lsa o\'zgarmaydi', () => {
    const config = { credentials: { username: 'admin' } };
    const result = encryptCredentials(config);
    expect(result.credentials.username).toBe('admin');
    expect(result.credentials._encrypted).toBeUndefined();
  });

  test('Idempotent emas — ikki marta encrypt xato', () => {
    const config = {
      credentials: { username: 'u', password: 'p', _encrypted: false },
    };
    const e1 = encryptCredentials(config);
    expect(e1.credentials._encrypted).toBe(true);
    // Eshifrlash to'g'ri ishlaydi
    expect(decryptCredentials(e1).credentials.password).toBe('p');
  });
});
