/** ダウンロードのファイル名の取り出し（CsvButton から使う）。純粋な関数（単体テストあり） */

/** Content-Disposition からファイル名を取り出す（日本語の名前は filename*=UTF-8''... に入っている） */
export function filenameOf(header: string, fallback: string): string {
  const star = /filename\*=UTF-8''([^;]+)/i.exec(header);
  if (star) {
    try {
      return decodeURIComponent(star[1].trim());
    } catch {
      // 壊れた値なら filename="..." を使う
    }
  }
  const m = /filename="([^"]+)"/.exec(header);
  return m ? m[1] : fallback;
}
