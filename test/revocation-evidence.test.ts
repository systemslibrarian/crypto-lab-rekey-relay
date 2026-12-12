import { describe, expect, it } from 'vitest';
import { revocationEvidence } from '../src/ui/revocation-evidence';

describe('revocation teaching verdict', () => {
  it('acknowledges relay refusal and successful retained readback independently', () => {
    expect(revocationEvidence(true, true)).toEqual({
      tone: 'alarm',
      headline: 'Relay stopped; retained access persisted',
    });
    expect(revocationEvidence(false, true).headline).toBe(
      'Retained access persisted; relay removal unconfirmed'
    );
  });

  it.each([true, false])('reports failed readback as inconclusive (relay stopped: %s)', (stopped) => {
    expect(revocationEvidence(stopped, false)).toEqual({
      tone: 'caution',
      headline: 'Readback did not establish revocation',
    });
  });
});
