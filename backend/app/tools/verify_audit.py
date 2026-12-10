"""監査ログのハッシュの連鎖を確かめる（改ざん検知。services/audit_chain.py）

使い方（サーバーで、backend のコンテナの中で実行する。読むだけで、DB は変えない）:
    podman exec <backend のコンテナ> python -m app.tools.verify_audit            # アンカーから末尾まで全部
    podman exec <backend のコンテナ> python -m app.tools.verify_audit --recent 10000   # 末尾から 1 万件だけ
    podman exec <backend のコンテナ> python -m app.tools.verify_audit --json     # 結果を JSON で
    # 順番 1234 の行のハッシュ（syslog の受け側と突き合わせる）
    podman exec <backend のコンテナ> python -m app.tools.verify_audit --show 1234

報告するもの: 途中の削除（順番の抜け）・書き換え（ハッシュの不一致）・末尾の削除・順番の重複・
あとから「対象外（0）」にされた疑いのある行。保持期間の削除（古い側から消える）は正当なので報告しない
（消えた先頭の直前をアンカーとして持ち、そこから確かめる）。

見つかった問題を調べ終えたら、その順番までを「確認済み」として受け入れる（アンカーを進める。行は消さない。
実行した OS の利用者・理由・前後のアンカーを、監査ログとアクティビティに残す。--yes が無ければ確かめてから行う）:
    podman exec -it <backend のコンテナ> python -m app.tools.verify_audit --accept 1234 --reason "障害対応で DB を戻したため"
既定（--accept なし）は読むだけで、DB は変えない。

終了コード: 0 = 問題なし（受け入れて、そのあとの検証も問題なし）/ 1 = 問題あり（受け入れられない・取りやめた）/
2 = 連鎖を使っていない（AUDIT_HASH_CHAIN・AUDIT_SYSLOG_HOST が無効）・引数の誤り /
3 = 受け入れたが、そのあとの検証でまだ問題が残っている（残った問題の順番を見て、続けて受け入れるか調べる）
限界: DB と worker を両方触れる人は連鎖を作り直せる。syslog の受け側に残ったハッシュ（"hash"）と、ここで --show した
ハッシュを突き合わせて初めて検出できる（docs/security.md「監査ログの外部転送と改ざん検知」）
"""
import argparse
import asyncio
import json
import sys

ACCEPT_WORD = "yes"


def parse_args(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="python -m app.tools.verify_audit",
        epilog="終了コード: 0 = 問題なし / 1 = 問題あり・受け入れられない・取りやめた / 2 = 連鎖を使っていない・引数の誤り / "
               "3 = 受け入れたが、まだ問題が残っている")
    p.add_argument("--recent", type=int, default=None, help="末尾からこの件数だけ確かめる（既定は全部）")
    p.add_argument("--json", action="store_true", help="結果を JSON で出す")
    what = p.add_mutually_exclusive_group()
    what.add_argument("--show", type=int, default=None, metavar="SEQ", help="この順番の行の時刻・操作・ハッシュを出す")
    what.add_argument("--accept", type=int, default=None, metavar="SEQ",
                      help="調べ終えた問題を確認済みにする: この順番までをアンカーにする（行は消さない）。"
                           "書き換えでハッシュも変わった記録は指定できない（1 つ後ろの順番を指定する。末尾の記録なら、"
                           "次の記録が連鎖に入ってから）。対象外（この版より前）の記録の問題も確認済みになる")
    p.add_argument("--reason", default="", help="--accept の理由（必須。監査ログに残す。ホストでだれが実行したかも書く）")
    p.add_argument("--yes", action="store_true", help="--accept の確認を省く")
    args = p.parse_args(argv)
    if args.accept is None and (args.reason or args.yes):
        p.error("--reason・--yes は --accept と一緒に指定してください")
    return args


def describe(result: dict) -> str:
    lines = []
    if result.get("mode") == "recent":
        lines.append(f"確かめた範囲: 順番 {result.get('seq_from')}〜{result.get('seq_to')}（直近 {result.get('checked')} 件）")
    else:
        lines.append(f"確かめた範囲: 順番 {result.get('seq_from')}〜{result.get('seq_to')}（{result.get('checked')} 件。"
                     f"保持期間の削除で消えた先頭の直前 = {result.get('anchor_seq')}）")
    if result["ok"]:
        lines.append("[OK] 問題は見つかりませんでした")
        return "\n".join(lines)
    shown = len(result["problems"])
    lines.append(f"[NG] 問題が {result['problem_count']} 件見つかりました"
                 + (f"（最初の {shown} 件を表示）" if result["problem_count"] > shown else ""))
    for x in result["problems"]:
        where = []
        if "seq" in x:
            where.append(f"順番 {x['seq']}（{x.get('at')} UTC・ID {x.get('id')}）")
        if "seq_from" in x:
            where.append(f"順番 {x['seq_from']}〜{x.get('seq_to', '')}")
        if "count" in x:
            where.append(f"{x['count']} 件")
        lines.append(f"  - {x['text']}: {' '.join(where)}")
    return "\n".join(lines)


async def show(seq: int) -> int:
    from sqlalchemy import select

    from app.core.database import AsyncSessionLocal
    from app.models.audit import AuditLog
    from app.services import audit_chain

    async with AsyncSessionLocal() as db:
        rows = (await db.execute(select(*audit_chain.ROW_COLUMNS).where(AuditLog.chain_seq == seq))).all()
    if not rows:
        print(f"順番 {seq} の行はありません（保持期間の削除で消えたか、まだ連鎖に入っていません）")
        return 1
    for r in rows:
        print(f"順番 {r.chain_seq}: {audit_chain.format_at(r.at)} UTC  {r.action}  {r.username or '-'}  ID {r.id}")
        print(f"  ハッシュ: {r.chain_hash}")
    return 0


async def accept(args: argparse.Namespace) -> int:
    from app.core.database import AsyncSessionLocal
    from app.services import audit_chain
    from app.tools.reset_admin import os_actor

    if not args.reason.strip():
        print("--reason に理由を書いてください（監査ログに残します）")
        return 1
    print(f"監査ログの連鎖の順番 {args.accept} までを「確認済み」にします（確かめる範囲の先頭が、その次の順番になります）。")
    print("あわせて、対象外（この版より前）の記録の問題（あとから対象外にされた疑い）も確認済みになります。")
    print("問題の原因を調べ終えてから行ってください。行ったこと・理由・実行した OS の利用者は監査ログに残ります"
          "（残るのはコンテナの中の利用者名とホスト名です。ホストでだれが実行したかは --reason に書いてください）。")
    if not args.yes:
        try:
            answer = input(f"続けるには {ACCEPT_WORD} と入力してください: ")
        except EOFError:
            answer = ""
        if answer.strip() != ACCEPT_WORD:
            print("取りやめました（podman exec で対話するには -it を付けるか、--yes を付けてください）")
            return 1
    async with AsyncSessionLocal() as db:
        try:
            detail = await audit_chain.accept(db, args.accept, args.reason, os_actor())
        except audit_chain.AcceptError as e:
            await db.rollback()
            print(f"[NG] {e}")
            return 1
        print(f"[OK] アンカーを {detail['anchor_before']} → {detail['anchor_after']} に進めました")
        result = await audit_chain.run_periodic_verify(db, force=True)  # システム状態の結果も、すぐ確かめ直す
    print(describe(result))
    return 0 if result["ok"] else 3


async def main(argv: list[str]) -> int:
    args = parse_args(argv)
    from app.core.database import AsyncSessionLocal
    from app.services import audit_chain

    if args.show is not None:
        return await show(args.show)
    if args.accept is not None:
        if not audit_chain.chain_active():
            print("監査ログの連鎖は使っていません")
            return 2
        return await accept(args)
    if not audit_chain.chain_active():
        print("監査ログの連鎖は使っていません（.env の AUDIT_HASH_CHAIN=true か AUDIT_SYSLOG_HOST で有効になります）")
        return 2
    if args.recent is not None and args.recent < 1:
        print("--recent は 1 以上にしてください")
        return 2
    async with AsyncSessionLocal() as db:
        result = await audit_chain.verify(db, recent=args.recent)
        numbers = await audit_chain.status_numbers(db)
    if args.json:
        print(json.dumps({**result, "pending": numbers["pending_chain"]}, ensure_ascii=False, indent=2))
    else:
        print(describe(result))
        if numbers["pending_chain"]:
            print(f"（まだ連鎖に入っていない記録が {numbers['pending_chain']} 件あります。worker が 30 秒ごとに入れます）")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main(sys.argv[1:])))
