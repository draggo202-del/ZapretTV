# ZapretTV 0.1.0

Android TV приложение для локального обхода DPI-блокировок (YouTube и др.).
Работает **полностью на телевизоре**, без root и без компьютера.

## Что внутри

Это форк Android-приложения **ByeByeDPI** (`romanvht/ByeByeDPI`, GPL-3.0): оболочка,
`VpnService`, `hev-socks5-tunnel` (tun2socks), UI, управление процессами и
D-pad-навигация для ТВ — от ByeByeDPI.

Движок — **byedpi** (`hufrea/byedpi`, MIT), закреплённый коммит `ba53229`
(тот же, что в ByeByeDPI 1.8.3).

Что добавлено/изменено в ZapretTV:

* **Стратегия по умолчанию:** `-U -g128 -r1+s`
  * `-U` — запрет UDP-ассоциации (QUIC-приложения откатываются на TCP);
  * `-g128` — TTL исходящих соединений 128 (как у Windows; на этом провайдере
    SYN с TTL 64 от Android-TV чаще попадал под блокировку);
  * `-r1+s` — `tlsrec`: ClientHello режется на две TLS-записи по SNI+1, DPI
    видит только первую (без полного SNI), сервер принимает обе.
* **DNS**: `mapdns` в `hev-socks5-tunnel` — VPN DNS `198.18.0.2`, приложения
  получают фейковые IP из `100.64.0.0/10`, а hev передаёт в SOCKS5 доменное имя.
* **DNS-over-TCP резолвер в byedpi** (`app/src/main/cpp/byedpi/zapret_dns.c`):
  провайдер отравляет UDP/53 (даже к 1.1.1.1) для заблокированных доменов,
  поэтому byedpi резолвит A-записи по TCP/53 через `1.1.1.1` и `8.8.8.8`.
* **Выбор живого IP**: TSPU периодически блэкхолит часть Google-адресов на
  уровне TCP SYN. `resolve()` в byedpi параллельно пробует TCP-коннект ко всем
  A-записям (happy-eyeballs, ~1.2 с) и берёт первый ответивший адрес.
* **Внешний SOCKS5 (опционально)**: настройка `upstream_proxy` (формат
  `host:port`, по умолчанию пусто). Если задана — локальный byedpi не
  запускается, весь трафик VPN идёт на этот SOCKS5 (например, на ПК с zapret).
* Переименование в **ZapretTV** (`applicationId com.zapret.tv`), ТВ-манифест
  (`LEANBACK_LAUNCHER`, баннер, `touchscreen` not required) унаследован.
* `app/src/main/cpp/tpws/` — исходники tpws из zapret v72.13 (первая версия
  форка). Сейчас **не собираются**, оставлены для справки: против текущего
  TSPU stream-стратегии tpws не сработали, а byedpi с `tlsrec` — сработал.

## Установка на ТВ

```bash
adb install -r ZapretTV-0.1.0-armeabi-v7a-release.apk
# или универсальный:
adb install -r ZapretTV-0.1.0-universal-release.apk
```

1. Запустить **ZapretTV** на телевизоре (пультом).
2. Нажать «Подключить» (карточка статуса) и разрешить VPN в системном диалоге.
3. Открыть YouTube — видео и звук работают.

Проверено на: realme Smart TV (Skyworth), Android 11 (SDK 30), `armeabi-v7a`,
без root, Wi-Fi. Сборка: `com.zapret.tv`, versionName `0.1.0`, versionCode 1.
APK подписан собственным ключом `keystore/zaprettv.jks`
(alias `zaprettv`, пароль `zaprettv`); для публикации сделайте свой ключ.

## Стратегия

Меняется в приложении: **Редактор → «Аргументы командной строки»** (или через
UI-настройки, если выключен режим командной строки). Ключи byedpi:

* `-U` — no-udp
* `-g<N>` — TTL всех исходящих
* `-r<pos>` — tlsrec (например `-r1+s` — по SNI+1; `-r0+sm` — середина SNI)
* `-f<pos>` — fake, `-n<host>` — подменить SNI в фейке, `-t<N>` — TTL фейка
* `-d<pos>`, `-s<pos>`, `-o<pos>`, `-q<pos>` — disorder/split/oob/disoob
* `-x2` — подробный лог byedpi в logcat (тег `proxy`)

Примечание: `tlsrec` применяется ко всем TLS-соединениям. Если какое-то
приложение/сайт начнёт ломаться — смените стратегию (или ограничьте byedpi
фильтрами `-H`/`-K`).

## Сборка

Нужны: JDK 17, Android SDK (platform 36, build-tools 36.0.0),
NDK 27.2.12479018, CMake 3.22.1 (ставятся через `sdkmanager`).

```bash
./gradlew :app:assembleRelease
# → app/build/outputs/apk/release/
```

Структура:

* `app/src/main/java/...` — Kotlin-оболочка ByeByeDPI + правки ZapretTV
  (`NativeEngine`, `NativeSession`, `ByeDpiVpnService`, `PreferencesUtils`).
* `app/src/main/cpp/` — CMake: движок `byedpi/` + `zapret_dns.c` +
  `byedpi-jni.c` + `hev-jni.c`; библиотека по-прежнему называется `libzapret.so`.
* `app/src/main/jni/hev-socks5-tunnel/` — hev-socks5-tunnel с сабмодулями
  (`src/core`, `third-part/{yaml,lwip,hev-task-system}`). В zip-архивах GitHub
  симлинки приходят текстовыми файлами — на Windows они восстановлены копиями.
* `keystore/zaprettv.jks` — ключ подписи (в исходный zip не включён).

## Ограничения

* UDP/QUIC не проксируется при `-U` (YouTube использует TCP-фолбэк).
* Приложение — не VPN-сервер: трафик не шифруется и никуда не отправляется,
  это локальный DPI-обход (как ByeByeDPI).
* Скриншоты (`screencap`) могут показывать заставку YouTube, хотя на экране
  ТВ идёт видео — аппаратный видео-слой не попадает в захват экрана.

## Лицензии и благодарности

* `romanvht/ByeByeDPI` — GPL-3.0 (оболочка и производная работа).
* `hufrea/byedpi` — MIT (движок).
* `heiher/hev-socks5-tunnel` — MIT (tun2socks).
* `bol-van/zapret` — MIT (tpws/идеи, `mapdns`-подход).
* `Flowseal/zapret-discord-youtube` — идеи стратегий (tlsrec/fake/SNI).
