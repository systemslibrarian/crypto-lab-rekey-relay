import { expect, test, vi } from 'vitest';
import { CAST, Lab } from '../src/ui/lab';

test('an interrupted second key set leaves both previous casts intact', () => {
  const lab = new Lab();
  const bbs = CAST.map((actor) => lab.bbs(actor));
  const afgh = CAST.map((actor) => lab.afgh(actor));
  let samples = 0;
  const random = vi.spyOn(crypto, 'getRandomValues').mockImplementation((bytes) => {
    if (++samples === CAST.length + 1) throw new Error('Classroom randomness unavailable');
    const sample = new Uint8Array(bytes!.buffer, bytes!.byteOffset, bytes!.byteLength);
    sample.fill(0);
    sample[sample.length - 1] = samples + 10;
    return bytes;
  });
  try {
    expect(() => lab.regenerate()).toThrow('Classroom randomness unavailable');
    expect(samples).toBe(CAST.length + 1);
    CAST.forEach((actor, index) => {
      expect(lab.bbs(actor)).toBe(bbs[index]);
      expect(lab.afgh(actor)).toBe(afgh[index]);
    });
  } finally {
    random.mockRestore();
  }
  lab.regenerate();
  CAST.forEach((actor, index) => {
    expect(lab.bbs(actor)).not.toBe(bbs[index]);
    expect(lab.afgh(actor)).not.toBe(afgh[index]);
  });
});
