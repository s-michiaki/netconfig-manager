/** タグの文字列の規則（TagInput から使う）。純粋な関数と上限（単体テストあり）。サーバーの規則と合わせる */

export const MAX_TAGS = 10; // 1 台に付けられる数（サーバーと同じ）

export const MAX_TAG_LENGTH = 30; // 1 つの長さ（コードポイント。サーバーと同じ）

/** 保存する表記（サーバーと同じ規則）: NFC・前後の空白を取る・途中の空白は 1 つの半角空白にまとめる */
export function clean(s: string): string {
  return s.normalize("NFC").trim().replace(/\s+/g, " ");
}

/** 同じタグとみなす鍵（NFKC して小文字化。サーバーは casefold なので、完全には同じにならない文字がある） */
export function keyOf(s: string): string {
  // サーバーの casefold に近づける（ß→ss など。それでも違う文字は、サーバーの 422 の文をそのまま出す）
  return s.normalize("NFKC").toLowerCase().replace(/ß/g, "ss").replace(/ς/g, "σ");
}

/** 区切り（カンマ・セミコロン（全角も）・改行）で分けて、空を捨てる */
export function splitInput(text: string): string[] {
  return text.split(/[,，;；\r\n]+/).map((t) => t.trim()).filter(Boolean);
}
