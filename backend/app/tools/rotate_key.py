"""暗号鍵（DEVICE_ENCRYPTION_KEY）の入れ替え: 古い鍵のデータを、今の鍵で暗号化し直す

.env の DEVICE_ENCRYPTION_KEY を新しい鍵にし、入れ替える前の鍵を DEVICE_ENCRYPTION_KEY_OLD に書いて setup.sh で
反映したあとに実行する（手順は docs/operations.md「暗号鍵の入れ替え」）:

    podman exec <backend コンテナ> python -m app.tools.rotate_key            # 確認だけ（データは書き換えない）
    podman exec <backend コンテナ> python -m app.tools.rotate_key --apply    # 今の鍵で暗号化し直す

- 対象は DB の暗号化した列すべてと、ターミナルの記録（*.cast.enc・*.txt.enc）。対象ごとに件数を表示する
- 今の鍵のものは飛ばすので、何度実行してもよい（途中で止まっても、もう一度実行すれば続きから）
- アプリを動かしたまま実行してよい（アプリは今の鍵と古い鍵の両方で読め、新しく書くものは今の鍵）
- 同時に 2 つは動かない（--apply のとき。Redis のロック）
- 鍵・復号した中身は表示しない。結果の件数は Redis に残し（システム状態に表示）、--apply の実行はアクティビティにも残す
- 「DEVICE_ENCRYPTION_KEY_OLD を外してよい」と表示するのは、古い鍵のままが 0 件で、飛ばしたもの・失敗したものも無いときだけ

終了コード: 0 = 正常 / 1 = 実行できない（設定・ロック・DB のエラー） / 2 = 復号できない・書き換えに失敗したものがある
"""
import argparse
import asyncio
import sys

from redis.exceptions import RedisError

from app.services import key_rotation, login_limit
from app.services.key_rotation import Report, TargetResult


def _line(t: TargetResult, apply: bool) -> str:
    parts = [f"{t.total} 件", f"今の鍵 {t.current}"]
    if apply:
        parts.append(f"暗号化し直した {t.rotated}")
    if t.old or not apply:
        parts.append(f"古い鍵のまま {t.old}")
    if t.skipped:
        parts.append(f"記録中・変更中のため飛ばした {t.skipped}" + (f"（うち記録中のターミナル {t.live}）" if t.live else ""))
    if t.plain:
        parts.append(f"平文の旧データ {t.plain}")
    if t.invalid:
        parts.append(f"復号できない {t.invalid}")
    if t.failed:
        parts.append(f"失敗 {t.failed}")
    return f"  {t.name}: " + "・".join(parts)


def print_report(r: Report) -> None:
    print("")
    mode = "暗号化し直しました（--apply）" if r.apply else "確認だけです（データは変えていません。実行するには --apply）"
    print(f"■ 結果: {mode}")
    print(f"  古い鍵のまま {r.old} 件・暗号化し直した {r.rotated} 件・復号できない {r.invalid} 件・失敗 {r.failed} 件")
    bad = [t for t in r.targets if t.where]
    if bad:
        print("")
        print("■ 復号できない・書き換えられなかった場所（消していません。どの鍵でも読めないデータは、元の鍵が見つからなければ"
              "作り直すしかありません）:")
        for t in bad:
            for w in t.where:
                print(f"  {t.name}: {w}")
            more = t.invalid + t.failed - len(t.where)
            if more > 0:
                print(f"  {t.name}: ほか {more} 件")
    if r.live:
        print("")
        print(f"■ 記録中のターミナルが {r.live} 件（記録のファイルの数）あるので飛ばしました。ターミナルが終わってから、"
              "もう一度 --apply を実行してください"
              "（始まってから 24 時間を過ぎた終わっていない記録は、終わったものとして扱います）")
    print("")
    if r.old_keys == 0:
        print("■ 古い鍵（DEVICE_ENCRYPTION_KEY_OLD）は設定されていません（入れ替えの途中ではありません）")
    elif r.can_drop_old_keys:
        print("■ 古い鍵のままのデータはありません。.env から DEVICE_ENCRYPTION_KEY_OLD を外して、setup.sh で反映してください")
        if r.invalid:
            print("  （復号できないデータは、古い鍵を外しても外さなくても読めません）")
    elif r.old and r.apply:
        print("■ まだ古い鍵のままのデータがあります。DEVICE_ENCRYPTION_KEY_OLD は外さないでください"
              "（もう一度 --apply を実行してください。記録中のファイルは、ターミナルを閉じてから）")
    elif r.old:
        print("■ 古い鍵のままのデータがあります。--apply で今の鍵に暗号化し直してください"
              "（それまで DEVICE_ENCRYPTION_KEY_OLD は外さないでください）")
    else:
        print("■ 読めなかった・書き換えられなかったものがあるため、古い鍵を外してよいとは言えません。"
              "DEVICE_ENCRYPTION_KEY_OLD は外さず、原因を取り除いてもう一度実行してください")


async def main(argv: list[str] | None = None) -> int:
    """実行して終了コードを返す。どう終わっても、使った Redis の接続と DB のエンジンを閉じる"""
    try:
        return await _main(argv)
    finally:
        try:
            await login_limit.close_client()
        except Exception:  # noqa: BLE001 - 後始末の失敗は無視する（終了コードを変えない）
            pass
        try:  # Redis を閉じるのに失敗しても、DB のエンジンは閉じる
            from app.core.database import engine
            await engine.dispose()
        except Exception:  # noqa: BLE001
            pass


async def _main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m app.tools.rotate_key",
                                description="古い暗号鍵（DEVICE_ENCRYPTION_KEY_OLD）のデータを、今の鍵で暗号化し直す")
    p.add_argument("--apply", action="store_true",
                   help="暗号化し直す（付けなければ確認だけ。データは書き換えず、確認した件数だけをシステム状態のために記録する）")
    args = p.parse_args(argv)
    print("暗号鍵の入れ替え: " + ("今の鍵で暗号化し直します" if args.apply else "確認だけです（データは変えません）"))
    try:
        report = await key_rotation.run(apply=args.apply, progress=lambda t: print(_line(t, args.apply), flush=True))
    except key_rotation.LockBusy:
        print("❌ 別の rotate_key が実行中です（終わってから実行してください。強制終了したときは、10 分ほどでロックが外れます）")
        return 1
    except RedisError as e:
        print(f"❌ Redis に接続できないため、同時実行を防げません。中止しました（{type(e).__name__}）")
        return 1
    except Exception as e:  # noqa: BLE001 - 値（暗号化した値・SQL のパラメータ）を含みうるので、種類だけを出す
        print(f"❌ 途中で止まりました（{type(e).__name__}）。済んだ分はそのままです。原因を取り除いて、もう一度実行すると続きから"
              "処理します")
        return 1
    print_report(report)
    return 2 if report.invalid or report.failed else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
