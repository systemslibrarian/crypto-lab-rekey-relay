export function revocationEvidence(relayStopped: boolean, readbackMatched: boolean): {
  tone: 'alarm' | 'caution';
  headline: string;
} {
  if (!readbackMatched) {
    return { tone: 'caution', headline: 'Readback did not establish revocation' };
  }
  return {
    tone: 'alarm',
    headline: relayStopped
      ? 'Relay stopped; retained access persisted'
      : 'Retained access persisted; relay removal unconfirmed',
  };
}
