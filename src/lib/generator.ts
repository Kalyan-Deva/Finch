// Password & passphrase generation. All randomness comes from
// crypto.getRandomValues via randomInt(), which uses rejection sampling —
// `random % n` would bias toward low values whenever n doesn't divide 2^32.
// Entropy figures shown in the UI are computed from the actual search space,
// not vibes: charset^length and words^count, reported as log2.

import { randomBytes } from "./crypto/encoding";

const LOWER = "abcdefghijklmnopqrstuvwxyz";
const UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS = "0123456789";
const SYMBOLS = "!@#$%^&*()-_=+[]{};:,.<>?";

/** Uniform integer in [0, max) without modulo bias. */
function randomInt(max: number): number {
  const limit = Math.floor(0x100000000 / max) * max;
  for (;;) {
    const bytes = randomBytes(4);
    const v = ((bytes[0] << 24) | (bytes[1] << 16) | (bytes[2] << 8) | bytes[3]) >>> 0;
    if (v < limit) return v % max;
  }
}

export interface PasswordOptions {
  length: number;
  upper: boolean;
  digits: boolean;
  symbols: boolean;
}

export function generatePassword(opts: PasswordOptions): { value: string; entropyBits: number } {
  const pools = [LOWER];
  if (opts.upper) pools.push(UPPER);
  if (opts.digits) pools.push(DIGITS);
  if (opts.symbols) pools.push(SYMBOLS);
  const charset = pools.join("");

  // Guarantee at least one char from each selected pool (then shuffle), so
  // "with digits" never silently produces a digit-free password.
  const chars: string[] = pools.map((p) => p[randomInt(p.length)]);
  while (chars.length < opts.length) chars.push(charset[randomInt(charset.length)]);
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return {
    value: chars.join(""),
    entropyBits: Math.round(opts.length * Math.log2(charset.length)),
  };
}

// 256 common, distinct, easy-to-type words → exactly 8 bits each.
// (1Password/EFF use a 1296-word list ≈ 10.3 bits/word; same idea, smaller.)
const WORDS = (
  "acid acorn actor alarm album alien alley amber angle ankle apple arrow atlas attic axis " +
  "bacon badge bagel banjo barn basil beach bean beard belt bench berry bison blade blaze " +
  "bloom board boat bolt bonus book booth bottle brave bread brick bridge broom brush bulb " +
  "bunny cabin cable cactus camel candle canoe cargo carrot castle cedar chair chalk charm " +
  "cheese cherry chess chief chill choir cider circle citrus civil clay cliff clock cloud " +
  "clover coach coast cobra cocoa coin comet coral couch cougar crab crane crayon cream " +
  "crisp crown cube curly cycle daisy dance deck deer delta denim depot dice diesel dime " +
  "dine dodge dome donut dove dozen dragon drum duck dune dusk eagle easel echo eel elbow " +
  "elder elk ember emerald engine envy fable falcon fancy fang fawn feast fence fern ferry " +
  "fiddle field fig flame flash fleet flint flute foam fog forge fossil fox frost fruit " +
  "galaxy garden gate gecko gem giant ginger glacier glass globe glove gold goose gourd " +
  "grape grill grove guitar gull habit halo harbor hawk hazel heron hill honey hoof horn " +
  "husky icing igloo inch iris iron island ivory ivy jade jaguar jazz jelly jewel jolly " +
  "judge juice jungle kayak kettle king kiosk kite kiwi knight koala lagoon lake lantern " +
  "lapel latch laurel lava lemon lentil lily lime linen lion lizard llama lobby lotus " +
  "lunar lynx magnet maple marble mango meadow melon mesa mint mocha molar moon moss " +
  "motel moth mule mural mustard napkin nectar nest noble north nova nugget oak oasis " +
  "ocean olive onion opal orbit organ otter owl"
).split(/\s+/);

if (WORDS.length !== 256) {
  // Fails loudly at module load in dev/tests if the list drifts.
  throw new Error(`Wordlist must be exactly 256 words, got ${WORDS.length}`);
}

export function generatePassphrase(wordCount: number): { value: string; entropyBits: number } {
  const words = Array.from({ length: wordCount }, () => WORDS[randomInt(WORDS.length)]);
  return {
    value: words.join("-"),
    entropyBits: wordCount * 8, // 256 words = exactly 8 bits per word
  };
}
