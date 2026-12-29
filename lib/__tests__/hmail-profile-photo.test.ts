import { describe, it, expect, vi } from 'vitest';
import { isProfilePhoto, validProfileFileHeader, readProfilePhoto, writeProfilePhoto, PROFILE_PHOTO_KEY, MAX_PROFILE_URI_CHARS, type ProfilePhotoClient } from '@/lib/hmail-profile-photo';

const photo = 'data:image/jpeg;base64,/9j/4AAQ';
function fake(accountId = 'own', privateMetadata = true) {
  return {
    getAccountId: vi.fn(() => accountId),
    advertisesPrivateBulwarkMetadata: vi.fn(() => privateMetadata),
    getBulwarkMetadata: vi.fn(async () => ({ [PROFILE_PHOTO_KEY]: { jpeg: photo } })),
    setBulwarkMetadata: vi.fn(async () => {}),
  } satisfies ProfilePhotoClient;
}
describe('Hmail self profile photo privacy and bounds', () => {
  it('accepts only small JPEG data URIs, never remote, SVG or arbitrary URLs', () => {
    expect(isProfilePhoto(photo)).toBe(true);
    for (const value of ['https://third.example/avatar', 'data:image/svg+xml;base64,PHN2Zz4=', 'javascript:alert(1)', 'data:image/jpeg;base64,X', photo + 'A'.repeat(MAX_PROFILE_URI_CHARS), {}]) {
      expect(isProfilePhoto(value)).toBe(false);
    }
  });
  it('checks claimed image file magic', () => {
    expect(validProfileFileHeader('image/jpeg', Uint8Array.from([255,216,255]))).toBe(true);
    expect(validProfileFileHeader('image/jpeg', Uint8Array.from([60,115,118]))).toBe(false);
    expect(validProfileFileHeader('image/png', Uint8Array.from([137,80,78,71,13,10,26,10]))).toBe(true);
    expect(validProfileFileHeader('image/webp', new TextEncoder().encode('RIFFabcxWEBP'))).toBe(true);
    expect(validProfileFileHeader('image/svg+xml', new TextEncoder().encode('<svg>'))).toBe(false);
  });
  it('reads and modifies only explicitly private metadata of own account, null removes it', async () => {
    const c = fake();
    expect(await readProfilePhoto(c, 'own')).toBe(photo);
    expect(c.getBulwarkMetadata).toHaveBeenCalledWith('own', { private: true });
    await writeProfilePhoto(c, 'own', photo);
    expect(c.setBulwarkMetadata).toHaveBeenCalledWith('own', PROFILE_PHOTO_KEY, { jpeg: photo }, { private: true });
    await writeProfilePhoto(c, 'own', null);
    expect(c.setBulwarkMetadata).toHaveBeenLastCalledWith('own', PROFILE_PHOTO_KEY, null, { private: true });
  });
  it('refuses shared account, missing private support and unsafe payloads before network', async () => {
    const c = fake();
    await expect(readProfilePhoto(c, 'shared')).rejects.toThrow();
    await expect(writeProfilePhoto(c, 'shared', photo)).rejects.toThrow();
    await expect(writeProfilePhoto(c, 'own', 'https://bad.example/photo')).rejects.toThrow();
    expect(c.getBulwarkMetadata).not.toHaveBeenCalled();
    expect(c.setBulwarkMetadata).not.toHaveBeenCalled();
    const d = fake('own', false);
    await expect(writeProfilePhoto(d, 'own', photo)).rejects.toThrow();
    expect(d.setBulwarkMetadata).not.toHaveBeenCalled();
  });
});
