/**
 * Private Hmail account photo, kept in the primary Inbox's private JMAP
 * metadata. No HTTP upload endpoint, third-party lookup or public URL.
 */
import type { JMAPClient } from '@/lib/jmap/client';

export const PROFILE_PHOTO_KEY = 'hmail-profile-photo';
export const MAX_PROFILE_FILE_BYTES = 5 * 1024 * 1024;
export const MAX_PROFILE_URI_CHARS = 6400;
const MAX_INPUT_PIXELS = 16_000_000;
const TYPES = new Set(['image/jpeg', 'image/png', 'image/webp']);

export type ProfilePhotoClient = Pick<JMAPClient, 'getAccountId' | 'advertisesPrivateBulwarkMetadata' | 'getBulwarkMetadata' | 'setBulwarkMetadata'>;

export function isProfilePhoto(value: unknown): value is string {
  return typeof value === 'string' && value.length <= MAX_PROFILE_URI_CHARS &&
    /^data:image\/jpeg;base64,\/9j\/[A-Za-z0-9+/]+={0,2}$/.test(value);
}

export function supportsProfilePhoto(client: ProfilePhotoClient): boolean {
  if (typeof client.getAccountId !== 'function' || typeof client.advertisesPrivateBulwarkMetadata !== 'function') return false;
  const id = client.getAccountId();
  return !!id && client.advertisesPrivateBulwarkMetadata(id);
}

export async function readProfilePhoto(client: ProfilePhotoClient, accountId: string): Promise<string | null> {
  if (client.getAccountId() !== accountId || !supportsProfilePhoto(client)) throw new Error('profile-photo-unavailable');
  const data = await client.getBulwarkMetadata(accountId, { private: true });
  if (!data) throw new Error('profile-photo-unavailable');
  const value = data[PROFILE_PHOTO_KEY];
  // Stalwart 1.3 requires each namespace to be a JSON object, not a scalar.
  const jpeg = value && typeof value === 'object' && !Array.isArray(value) ? (value as { jpeg?: unknown }).jpeg : null;
  return isProfilePhoto(jpeg) ? jpeg : null;
}

export async function writeProfilePhoto(client: ProfilePhotoClient, accountId: string, photo: string | null): Promise<void> {
  if (client.getAccountId() !== accountId || !supportsProfilePhoto(client)) throw new Error('profile-photo-unavailable');
  if (photo !== null && !isProfilePhoto(photo)) throw new Error('profile-photo-invalid');
  await client.setBulwarkMetadata(accountId, PROFILE_PHOTO_KEY, photo === null ? null : { jpeg: photo }, { private: true });
}

/** Reject non-raster content even if it was relabelled with an accepted MIME. */
export function validProfileFileHeader(type: string, bytes: Uint8Array): boolean {
  if (type === 'image/jpeg') return bytes[0] === 255 && bytes[1] === 216 && bytes[2] === 255;
  if (type === 'image/png') return [137,80,78,71,13,10,26,10].every((v, i) => bytes[i] === v);
  if (type === 'image/webp') return [82,73,70,70].every((v, i) => bytes[i] === v) &&
    [87,69,66,80].every((v, i) => bytes[i + 8] === v);
  return false;
}

/** Decode on-device, center-crop, remove metadata/transparency, re-encode only
 * a small static JPEG, then discard the original. Never sends source bytes. */
export async function normalizeProfileFile(file: File): Promise<string> {
  if (!TYPES.has(file.type) || file.size <= 0 || file.size > MAX_PROFILE_FILE_BYTES ||
      !validProfileFileHeader(file.type, new Uint8Array(await file.slice(0, 12).arrayBuffer()))) {
    throw new Error('profile-photo-invalid');
  }
  const src = URL.createObjectURL(file);
  try {
    const image = await new Promise<HTMLImageElement>((resolve, reject) => {
      const img = new Image();
      img.onload = () => resolve(img);
      img.onerror = () => reject(new Error('profile-photo-invalid'));
      img.src = src;
    });
    if (!image.naturalWidth || !image.naturalHeight ||
        image.naturalWidth * image.naturalHeight > MAX_INPUT_PIXELS) throw new Error('profile-photo-invalid');
    const crop = Math.min(image.naturalWidth, image.naturalHeight);
    const canvas = document.createElement('canvas');
    const ctx = canvas.getContext('2d');
    if (!ctx) throw new Error('profile-photo-invalid');
    for (const size of [128, 96, 64]) {
      canvas.width = size;
      canvas.height = size;
      ctx.fillStyle = '#fff';
      ctx.fillRect(0, 0, size, size);
      ctx.drawImage(image, (image.naturalWidth - crop) / 2, (image.naturalHeight - crop) / 2, crop, crop, 0, 0, size, size);
      for (const quality of [0.86, 0.7, 0.5, 0.35]) {
        const photo = canvas.toDataURL('image/jpeg', quality);
        if (isProfilePhoto(photo)) return photo;
      }
    }
    throw new Error('profile-photo-invalid');
  } finally {
    URL.revokeObjectURL(src);
  }
}
