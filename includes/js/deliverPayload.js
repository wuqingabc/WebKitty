// @ts-nocheck

var ELFLDR = 'http://127.0.0.1:9021';

var needsPayloadLoader = false;

/**
 * POSTs raw ELF bytes directly to elfldr.
 */
function sendPayload(bytes, name, onDone, args) {
    var endpoint = ELFLDR;
    var payloadName = name || 'payload.elf';
    var query = '?pipe=0' + (args ? '&args=' + encodeURIComponent(args) : '');
    var xhr = new XMLHttpRequest();
    xhr.open('POST', endpoint + '/' + encodeURIComponent(payloadName) + query);
    xhr.setRequestHeader('Content-Type', 'text/plain');
    xhr.onload = function () { if (onDone) onDone(xhr.status, xhr.responseText); };
    xhr.onerror = function () { if (onDone) onDone(0, 'request failed'); };
    var data = (bytes instanceof Uint8Array) ? bytes : new Uint8Array(bytes);
    xhr.send(data);
}

/**
 * Fetches a payload from url then POSTs its bytes to elfldr via sendPayload.
 */
function loadAndSend(url, onDone, name, args) {
    var xhr = new XMLHttpRequest();
    xhr.open('GET', url);
    xhr.responseType = 'arraybuffer';
    xhr.onload = function () {
        if (xhr.status === 200 || xhr.status === 304) {
            // Updated to use getPayloadName
            var payloadName = name || (url.indexOf("blob:") === 0 ? "payload.elf" : getPayloadName(url));
            sendPayload(xhr.response, payloadName, onDone, args);
        } else {
            if (onDone) onDone(xhr.status, 'could not load ' + url);
        }
    };
    xhr.onerror = function () { if (onDone) onDone(0, 'could not load ' + url); };
    xhr.send();
}

/**
 * A legacy friendly way to get the payload name from a URL.
 */
function getPayloadName(url) {
    var dynamicName = "payload.elf";
    if (url) {
        var parts = url.split("/");
        var lastPart = parts[parts.length - 1];
        if (lastPart) {
            var cleanName = lastPart.split("?")[0];
            if (cleanName) {
                dynamicName = cleanName;
            }
        }
    }

    return dynamicName;
}

/**
 * sends an ELF to elfldr using the POST binary stream method.
 */
function sendElfToElfldr(url, payloadName, onDone, args) {
    var fileName = payloadName || getPayloadName(url);

    loadAndSend(url, function (status, responseText) {
        var ok = (status === 200 || status === 202);
        if (ok) {
            var msg = (window.lang.elfLoaderResponse ||
                "\nPayload sent successfully through the Elf Loader!\nStatus: {status} {statusText}\nResponse: {body}")
                .replace("{status}", status)
                .replace("{statusText}", "OK")
                .replace("{body}", responseText || "");
            log(msg, "green");
        }
        if (onDone) onDone(ok, responseText);
    }, fileName, args);
}

/**
 * 让 elfldr 自己下载并 spawn 一个 ELF(GET + `?uri=` 参数)。
 *
 * elfldr(9021)的 on_connection 只认 magic(ELF/file/http/GET/SELF),不认 POST ——
 * sendElfToElfldr 用 XHR POST 发字节,HTTP 方法 "POST" 不匹配任何 magic,elfldr 回
 * "Unknown payload format" 裸文本(无 HTTP 头/无 CORS 头),XHR 无法解析 → onerror。
 * 正确姿势是 GET + `?uri=<url>`,由 elfldr 的 payload_readhttp 先回 HTTP 200(带
 * `Access-Control-Allow-Origin: *`),再自己下载 uri 内容并 spawn。
 *
 * 注意 elfldr 的 payload_readhttp 会把输出 uri 变量覆盖成 `uri=` 参数的值,
 * args/pipe 两个参数只能从该 uri(即 downloader_url)自己的 query 里提取
 * (on_connection 里的 uri_get_param(uri, "args"))。所以这里把 args 与 pipe 拼进
 * downloader_url 的 query,而不是作为独立的 GET 参数 —— 拼成独立参数会被丢掉。
 */
function sendUriToElfldr(url, payloadName, onDone, args) {
    var fileName = payloadName || getPayloadName(url);

    var dlUrl = url;
    if (args) {
        dlUrl += (dlUrl.indexOf('?') === -1 ? '?' : '&') + 'args=' + encodeURIComponent(args);
    }
    dlUrl += (dlUrl.indexOf('?') === -1 ? '?' : '&') + 'pipe=0';

    var endpoint = ELFLDR + '/' + encodeURIComponent(fileName) +
        '?uri=' + encodeURIComponent(dlUrl);

    var xhr = new XMLHttpRequest();
    xhr.open('GET', endpoint);
    xhr.timeout = 30000;
    xhr.onload = function () {
        // payload_readhttp 先回 HTTP 200,再异步下载+spawn。
        if (onDone) onDone(xhr.status === 200, xhr.responseText);
    };
    xhr.onerror = function () { if (onDone) onDone(false, 'request failed'); };
    xhr.ontimeout = function () { if (onDone) onDone(false, 'timeout'); };
    xhr.send();
}

/**
 * Returns true if the payload path contains an elf extension.
 */
function isPayloadElf(path) {
    return (path.indexOf('.elf') != -1);
}

/**
 * probes if elfldr is actively listening on port 9021.
 */
function probeElfLoader() {
    return new Promise(function (resolve) {
        var ps4Ip = (typeof user !== "undefined" && user.ip) ? user.ip : "127.0.0.1";
        var endpoint = "http://" + ps4Ip + ":9021/";
        
        var xhr = new XMLHttpRequest();
        xhr.open("GET", endpoint, true);
        xhr.timeout = 2000; // 2 second timeout
        
        xhr.onload = function () {
            log("Elfldr probe response: " + xhr.status + " " + xhr.statusText);
            // Even a 404 or connection response means something is listening on port 9021
            resolve(true);
        };
        
        xhr.onerror = function () {
            log("Elfldr probe failed: " + xhr.status + " " + xhr.statusText);
            // Connection refused / unreachable means elfldr is not running
            resolve(false);
        };
        
        xhr.ontimeout = function () {
            log("Elfldr probe timed out");
            resolve(false);
        };
        
        try {
            xhr.send();

            log("[elfldr probe] ip: " + ps4Ip);
            log("[elfldr probe] URL: " + endpoint);
            log("[elfldr probe] Page: " + location.href);
            log("[elfldr probe] Origin: " + location.origin);
            return;
        } catch (e) {
            resolve(false);
        }
    });
}

function getPayload(payloadUrl, onLoadEndCallback) {
    var req = new XMLHttpRequest();
    req.open("GET", payloadUrl);
    req.responseType = "arraybuffer";
    req.onload = function (event) {
        if (onLoadEndCallback) onLoadEndCallback(req, event);
    };
    req.onerror = function (event) {
        if (onLoadEndCallback) onLoadEndCallback(req, event);
    };
    req.send();
}

function sendPayloadWithTimeout(url, data, timeoutMs, onResult) {
    var req = new XMLHttpRequest();
    var finished = false;
    var timer = null;

    function complete(success) {
        if (finished) return;
        finished = true;
        if (timer) clearTimeout(timer);
        onResult(success, req);
    }

    timer = setTimeout(function () {
        complete(false);
    }, timeoutMs || 8000);

    req.onload = function () {
        if (req.status === 200 || req.status == 202) {
            complete(true);
        } else {
            log(window.lang.httpStatus.replace("{status}", req.status), "red");
            log(window.lang.responseBody.replace("{body}", req.responseText), "red");
            complete(false);
        }
    };

    req.onerror = function () {
        complete(false);
    };

    try {
        req.open("POST", url, true);
        req.send(data);
    } catch (e) {
        complete(false);
    }
}

/**
 * Sends a payload to the PS4.
 *  - .elf: elfldr on port 9021 (POST binary upload)
 *            If elfldr isn't running yet, boots it first via GoldHEN (port 9090).
 *  - .bin: GoldHEN / nexHEN binloader on port 9090.
 */
function Loadpayloadlocal(PLfile, name, id, needsPayloadLoader, customPort) {
    var ps4Ip = (typeof user !== "undefined" && user.ip) ? user.ip : "127.0.0.1";
    ELFLDR = "http://" + ps4Ip + ":9021";

    var handleFallback = function () {
        if (id === "ElfLoader") {
            PLfile = "./includes/payloads/Bins/elfldr.bin";
        }
        if (isFirmwareSupported(user.ps4Fw)) {
            if (!isHttps()) {
                if (requiresPayloadServer(needsPayloadLoader)) {
                    return;
                }
                if (id == "jailbreak") {
                    log("Failed to load with jailbreak id", 'orange');
                    return; 
                }
                if (confirm(window.lang.disabledBinloader)) {
                    Loadpayloadonline(PLfile);
                }
            } else {
                Loadpayloadonline(PLfile);
            }
        } else {
            alert(window.lang.binLoaderNotDetected);
        }
    };

    // fetch payload binary and send via GoldHEN port 9090
    var sendViaBinLoader = function (binPath, onComplete) {
        getPayload(binPath, function (fetchReq) {
            if (!fetchReq || (fetchReq.status !== 200 && fetchReq.status !== 304) || !fetchReq.response) {
                onComplete(false);
                return;
            }
            var targetPort = customPort || 9090;
            var targetUrl = "http://" + ps4Ip + ":" + targetPort + "/";
            sendPayloadWithTimeout(targetUrl, fetchReq.response, 5000, function (success) {
                onComplete(success);
            });
        });
    };

    var resolvedName = name || getPayloadName(PLfile);

    var cleanPath = (PLfile || "").split('?')[0].split('#')[0].toLowerCase();
    var isElf = cleanPath.indexOf(".elf") !== -1 ||
        (resolvedName && resolvedName.toLowerCase().endsWith(".elf"));

    if (isElf && cleanPath.indexOf('linux') == -1) {
        var checkAndBootElfldr = function () {
            ps4Ip = (typeof user !== "undefined" && user.ip) ? user.ip : "127.0.0.1";
            ELFLDR = "http://" + ps4Ip + ":9021";

            log(window.lang.elfLoaderStarting || "Starting Elf Loader...");
            sendViaBinLoader("./includes/payloads/Bins/elfldr.elf", function (goldHenSuccess) {
                if (!goldHenSuccess) {
                    if (!needsPayloadLoader) {
                        log(window.lang.binLoaderNotResponding, "red");
                    }
                    handleFallback();
                    return;
                }

                // Wait 5 s for elfldr to boot on port 9021, then retry sending the ELF
                setTimeout(function () {
                    log(window.lang.elfLoaderSending || "Sending payload to the Elf Loader...");
                    sendElfToElfldr(PLfile, name, function (retrySuccess) {
                        if (!retrySuccess) handleFallback();
                    });
                }, 3000);
            });
        };

        // First, check if elfldr is already running on port 9021
        sendElfToElfldr(PLfile, name, function (success) {
            if (success) return;

            // If not running, boot it via GoldHEN binloader
            if (ps4Ip === "127.0.0.1" && !isPS4Console() && !isLocalIP(window.location.hostname)) {
                guessIp().then(function () {
                    checkAndBootElfldr();
                }).catch(function () {
                    handleFallback();
                });
            } else {
                checkAndBootElfldr();
            }
        });

    } else {
        getPayload(PLfile, function (fetchReq) {
            if (fetchReq && fetchReq.status === 404) {
                log(window.lang.payloadNotFound.replace("{payload}", name) + PLfile, "red");
                return;
            }

            if (!fetchReq || (fetchReq.status !== 200 && fetchReq.status !== 304) || !fetchReq.response) {
                handleFallback();
                return;
            }

            log(window.lang.payloadLoaderSending.replace("{payload}", name));

            var targetPort = customPort || 9090;
            var targetName = customPort ? window.lang.customPort : "GoldHEN / nexHEN";
            var targetUrl = "http://" + ps4Ip + ":" + targetPort + "/";

            sendPayloadWithTimeout(targetUrl, fetchReq.response, 5000, function (success) {
                if (success) {
                    var msg = window.lang.payloadLoaderSendSuccess.replace("{payload}", name) +
                        ps4Ip + " (" + targetName + ")";
                    log(msg);
                    if (getPs4FwVersion() == 4.74) log(window.lang.firmwareNotificationsUnavailable, "grey");
                } else {
                    var errorMsg = window.lang.payloadLoaderSendFailed.replace("{payload}", name) + ps4Ip;
                    log(errorMsg, "red");
                    if (requiresPayloadServer(needsPayloadLoader)) {
                        return;
                    }
                    setTimeout(function () {
                        handleFallback();
                    }, 500);
                }
            });
        });
    }
}

/**
 * Loads a payload directly via WebKit exploit / session storage.
 */
function Loadpayloadonline(PLfile) {
    if (PLfile == undefined || PLfile == null) {
        // Run BinLoader
        storage.session.set("binloader", 1);
    } else {
        storage.session.set("payload_path", PLfile);
    }

    if (isPS4Console()) {
        jailbreak();
    }
}

// Custom Uploaded Payload
function customPayload(payloadFile) {
    if (!payloadFile) {
        alert(window.lang.emptyPayloadFile);
        return;
    }
    Loadpayloadlocal(URL.createObjectURL(payloadFile), payloadFile.name, payloadFile.id);
    log(window.lang.customPayloadLoaded + payloadFile.name);
}

function payloadRouter(payload) {
    if (!isPayloadSupported(payload)) {
        alert(window.lang.unsupportedFirmware + user.ps4Fw);
        return;
    }
    // It's a BinLoader
    if (payload.src == undefined && payload.legacySrc == undefined) {
        Loadpayloadonline(undefined);
    } else {
        // check for firmware to load a legacy payload instead
        if (getPs4FwVersion() <= 4.74 && payload.legacySrc != undefined) {
            payload.src = payload.legacySrc;
        }

        Loadpayloadlocal(payload.src, payload.name, payload.id, payload.needsPayloadLoader);
        // install both base and update for psvue
        if (payload.id == 'PSVue') {
            payload.src = payload.src.replace('base', '124');
            Loadpayloadlocal(payload.src, payload.name, payload.id, payload.needsPayloadLoader);
        }
    }
}

function requiresPayloadServer(needsPayloadLoader) {
    if (needsPayloadLoader) {
        alert(window.lang.binLoaderNotDetected + "\n\n" + window.lang.payloadRequiresPayloadLoader);
        return true;
    }
    return false;
}

// ===== 鲁哆啦接入(方案 B):WebKitty → nexHEN → 直接进 Ludora =====
// nexHEN 是 .bin、经 binloader(9090)加载。要让「nexHEN 一启动就自动拉起 Ludora」,
// 须在加载 nexHEN 之前先把自包含下载器 ELF 经 elfldr(9021)下发并喂 argv[7]=nexhen,
// 由它把 ludora_autorun.elf 落到 /data/nexHEN/payloads/ 并写平铺 payloads.ini
// (「ludora_autorun.elf?autoload」,无 section 头;见 ludora-jb-host payloads/downloader-elfldr/main.c)。
// 下载参数取自同源 POST /jb/host/pkg/token 的 downloader_url / pkg_url / sha256 /
// autorun_url / autorun_sha256 / pkg_size / autorun_size。
// 🔴 失败不阻断:任何异常/超时都回退为「只加载 nexHEN」,不破坏 GoldHEN/PS4HEN 原路径。
// 🔴 未真机验证:elfldr HTTP `args` 的空格分词(argv)与「下载器完成先于 nexHEN 读
//    payloads.ini」的时序,须真机确认后收口。
function isNexHENPayload(path) {
    return typeof path === 'string' && path.toLowerCase().indexOf('nexhen') !== -1;
}

// 前提:elfldr(9021)已由调用方(exploit 模块,用其 PayloadLoader/注入原语拉起 elfldr.bin)。
// 此函数只负责取参 + 经 sendUriToElfldr 下发下载器 ELF(带 args)。
function injectLudoraDownloader(target, onDone) {
    var t = target || 'nexhen';
    function finish(ok) { if (typeof onDone === 'function') onDone(!!ok); }
    try {
        fetch('/jb/host/pkg/token', { method: 'POST', credentials: 'include' })
            .then(function (r) { return (r && r.ok) ? r.json() : null; })
            .then(function (tj) {
                if (!tj || !tj.downloader_url || !tj.autorun_url) { finish(false); return; }
                var args = [
                    tj.pkg_url || '', tj.sha256 || '',
                    tj.autorun_url || '', tj.autorun_sha256 || '',
                    String(tj.pkg_size || 0), String(tj.autorun_size || 0), t
                ].join(' ');
                function sendDl() { sendUriToElfldr(tj.downloader_url, 'ludora_downloader.elf', finish, args); }
                if (typeof probeElfLoader === 'function') {
                    probeElfLoader().then(function (up) { if (up) sendDl(); else finish(false); });
                } else {
                    sendDl();
                }
            })
            .catch(function () { finish(false); });
    } catch (e) { finish(false); }
}

// ===== 鲁哆啦下载器注入:共享编排(引擎无关) =====
// 让「兼容 goldhen + nexHEN」的下载器注入逻辑在 slopkit / relapse / wobkot 三个引擎间
// 复用。引擎只负责三件引擎相关的事,通过 adapter 传入:
//   bootElfldr()      —— 用引擎自己的原语把 elfldr.bin mmap + pthread_create 拉起,
//                       让 9021 监听(长期驻留,不 join)。返回是否成功(可 async)。
//   waitForElfldr(ms) —— (可选)引擎相关的「等 9021 起来」。不提供则用本模块默认的
//                       probeElfLoader(XHR GET 9021)。slopkit 传 connect syscall 轮询
//                       以保持既有真机行为等价。返回 Promise<bool>。
//   readDlStatus()    —— 读 /data/.ludora_dl_status,返回 32 字节的 DataView/Uint8Array
//                       或 null(读不到)。可选:不提供则跳过进度轮询。
// 本模块负责:判定 target(nexhen/goldhen)、取参(token→同源 json 回退)、等 9021、
// 下发下载器、轮询状态显示进度。
// 🔴 失败不阻断:任何异常/超时都返回 false,调用方回退为「只加载 HEN」。
const DL_MAGIC = 0x4c445044;
const DL_DONE = 0x7f;
const DL_FAILED = 0x80;
const DL_FINAL_FAIL = 0xffffffff;
const DL_STAGE_BODY = 7;
const DL_STALL_MS = 120000;

// 由 payload_path 判定注入目标:nexhen / goldhen / null(非目标则跳过)。
function ludoraTargetFromPath(path) {
    if (typeof path !== 'string') return null;
    var p = path.toLowerCase();
    if (p.indexOf('nexhen') !== -1) return 'nexhen';
    if (p.indexOf('goldhen') !== -1) return 'goldhen';
    return null;
}

function _dlHx(n) { return '0x' + (n >>> 0).toString(16); }

async function _fetchLudoraParams(mark) {
    var dlp = null;
    var t0 = Date.now();
    // 带超时的 fetch。wb(afterglow)越狱后 fetch 可能永久挂起(不 resolve 不 reject),
    // 之前"检查鲁哆啦"停住就是这里 token/params 的 fetch 挂死;套超时 + 逐条 mark,
    // 一次真机即可看清是 token 挂还是 json 挂、还是各自耗时多少。
    function _tfetch(url, opts, ms) {
        return new Promise(function (resolve) {
            var done = false;
            var timer = setTimeout(function () {
                if (!done) { done = true; resolve({ timeout: true }); }
            }, ms || 8000);
            fetch(url, opts).then(function (r) {
                if (!done) { done = true; clearTimeout(timer); resolve({ res: r }); }
            }, function (e) {
                if (!done) { done = true; clearTimeout(timer); resolve({ err: e }); }
            });
        });
    }
    try {
        var r1 = await _tfetch('/jb/host/pkg/token', { method: 'POST', credentials: 'include' }, 8000);
        if (r1.res && r1.res.ok) {
            var tj = await r1.res.json();
            dlp = {
                downloader_url: String(tj.downloader_url || ''),
                pkg_url: String(tj.pkg_url || ''),
                autorun_url: String(tj.autorun_url || ''),
                sha256: String(tj.sha256 || ''),
                sha2562: String(tj.autorun_sha256 || ''),
                pkg_size: String(tj.pkg_size || 0),
                autorun_size: String(tj.autorun_size || 0),
            };
            if (mark) mark('DLPARAMS', 'token-ok ' + (Date.now() - t0) + 'ms');
        } else if (r1.timeout) {
            if (mark) mark('DLPARAMS', 'token-timeout ' + (Date.now() - t0) + 'ms');
        } else if (r1.err) {
            if (mark) mark('DLPARAMS', 'token-err ' + (r1.err && r1.err.message ? r1.err.message : String(r1.err)));
        } else {
            if (mark) mark('DLPARAMS', 'token-http ' + (r1.res ? r1.res.status : '?'));
        }
    } catch (e) {
        if (mark) mark('DLPARAMS', 'token-threw ' + (e && e.message ? e.message : String(e)));
    }
    if (!dlp) {
        try {
            var r2 = await _tfetch('ludora-download-params.json', null, 8000);
            if (r2.timeout) {
                if (mark) mark('DLPARAMS', 'json-timeout ' + (Date.now() - t0) + 'ms');
            } else if (r2.err) {
                if (mark) mark('DLPARAMS', 'json-err ' + (r2.err && r2.err.message ? r2.err.message : String(r2.err)));
            } else if (!r2.res || !r2.res.ok) {
                if (mark) mark('DOWNLOADER-PARAMS', 'no-token-no-json http=' + (r2.res ? r2.res.status : '?'));
            } else {
                dlp = await r2.res.json();
                if (mark) mark('DLPARAMS', 'json-ok ' + (Date.now() - t0) + 'ms');
            }
        } catch (e) {
            if (mark) mark('DLPARAMS', 'json-threw ' + (e && e.message ? e.message : String(e)));
        }
    }
    return dlp;
}

function _waitForElfldr(timeoutMs) {
    return new Promise(function (resolve) {
        var deadline = Date.now() + (timeoutMs || 10000);
        (function poll() {
            if (typeof probeElfLoader === 'function') {
                probeElfLoader().then(function (up) {
                    if (up) { resolve(true); return; }
                    if (Date.now() >= deadline) { resolve(false); return; }
                    setTimeout(poll, 300);
                });
            } else {
                if (Date.now() >= deadline) { resolve(false); return; }
                setTimeout(poll, 300);
            }
        })();
    });
}

function _pollDlStatus(readDlStatus, state, mark) {
    var seq = -1, lastSeqAt = Date.now(), lastStage = 0;
    var lastBytes = -1, lastAt = 0;
    return new Promise(function (resolve) {
        function tick() {
            var magic = 0, stage = 0, detail0 = 0, detail1 = 0, sequence = 0;
            try {
                var buf = readDlStatus();
                if (buf) {
                    var dv = (buf instanceof DataView) ? buf : new DataView(buf.buffer, buf.byteOffset || 0, 32);
                    magic = dv.getUint32(0, true) >>> 0;
                    stage = dv.getUint32(8, true) >>> 0;
                    detail0 = dv.getUint32(16, true) >>> 0;
                    detail1 = dv.getUint32(20, true) >>> 0;
                    sequence = dv.getUint32(24, true) >>> 0;
                }
            } catch (e) { }
            if (magic === DL_MAGIC) {
                if (sequence !== seq) {
                    seq = sequence; lastStage = stage; lastSeqAt = Date.now();
                    if (mark) mark('ELFLDR2-POLL', 'stage=' + stage + ' d0=' + detail0 + ' d1=' + _dlHx(detail1) + ' seq=' + sequence);
                    if (stage === DL_STAGE_BODY && detail1 > 0 && detail1 !== DL_FINAL_FAIL) {
                        var pct = Math.floor(detail0 * 100 / detail1);
                        lastBytes = detail0; lastAt = Date.now();
                        if (state) state('下载中 ' + pct + '% · ' + (detail0 >> 20) + '/' + (detail1 >> 20) + ' MB', 'warn');
                    }
                }
                if (stage === DL_DONE) {
                    if (state) state(detail0 === 1 ? '鲁哆啦已经安装，正在启动鲁哆啦…' : '鲁哆啦未安装，正在下载安装后启动', 'ok');
                    resolve(true);
                    return;
                }
                if (stage === DL_FAILED && detail1 === DL_FINAL_FAIL) {
                    if (state) state('下载失败', 'bad');
                    resolve(false);
                    return;
                }
            }
            if (Date.now() - lastSeqAt >= DL_STALL_MS) {
                if (mark) mark('ELFLDR2-TIMEOUT', 'stage=' + lastStage);
                resolve(false);
                return;
            }
            setTimeout(tick, 200);
        }
        tick();
    });
}

// 完整编排。engine = { bootElfldr, waitForElfldr?, readDlStatus?, state?, mark? }。
// 返回 true/false(仅表示下载器已成功投递;失败不阻断,调用方回退只加载 HEN)。
async function runLudoraInjection(payload_path, engine) {
    var target = ludoraTargetFromPath(payload_path);
    if (!target) return false;
    var bootElfldr = engine && engine.bootElfldr;
    var waitForElfldr = (engine && engine.waitForElfldr) || _waitForElfldr;
    var readDlStatus = engine && engine.readDlStatus;
    var writeNexHenConfig = engine && engine.writeNexHenConfig;
    var state = (engine && engine.state) || function () { };
    var mark = (engine && engine.mark) || function () { };
    if (typeof bootElfldr !== 'function') { mark('LUDORA-SKIP', 'no-bootElfldr'); return false; }

    // nexhen:在拉起 elfldr / 下发下载器之前,先用裸 syscall 提前写 payloads.ini。
    // 这样配置先于 pkg 就位,即便 pkg 下载失败,nexHEN 每次解锁仍会按配置拉起
    // ludora_autorun.elf(autorun elf 本体仍由 C 下载器写)。失败不阻断。
    if (target === 'nexhen' && typeof writeNexHenConfig === 'function') {
        try { await writeNexHenConfig(); }
        catch (e) { mark('NEXHEN-CFG-THREW', e && e.message ? e.message : String(e)); }
    }

    state('检查鲁哆啦是否已经安装中…', 'warn');
    try {
        var dlp = await _fetchLudoraParams(mark);
        if (!dlp || !dlp.downloader_url || !dlp.pkg_url || !dlp.autorun_url) {
            mark('DOWNLOADER-PARAMS', 'unavailable');
            return false;
        }
        // 1) 拉起 elfldr(引擎相关)
        var booted = await bootElfldr();
        if (!booted) { mark('LUDORA-BOOT-ELFLDR', 'failed'); return false; }
        // 2) 等 9021(引擎相关,默认 probeElfLoader;引擎可覆盖为 connect 轮询)
        var up = await waitForElfldr(10000);
        if (!up) { mark('LUDORA-ELFLDR', '9021-timeout'); return false; }
        // 3) 下发下载器
        var args = [dlp.pkg_url, dlp.sha256, dlp.autorun_url, dlp.sha2562,
            dlp.pkg_size, dlp.autorun_size, target].join(' ');
        // 引擎可覆盖为 syscall 直连(绕开 XHR 跨域 CORS);默认仍走 XHR sendUriToElfldr。
        var sendUri = (engine && engine.sendUri) || sendUriToElfldr;
        var sent = await new Promise(function (resolve) {
            sendUri(dlp.downloader_url, 'ludora_downloader.elf', function (ok) { resolve(!!ok); }, args);
        });
        if (!sent) { mark('LUDORA-SEND', 'send-failed'); return false; }
        mark('LUDORA-TRIGGER', 'downloader dispatched');
        // 4) 轮询状态(可选)
        if (typeof readDlStatus === 'function') {
            return await _pollDlStatus(readDlStatus, state, mark);
        }
        return true;
    } catch (e) {
        mark('LUDORA-THREW', e && e.message ? e.message : String(e));
        return false;
    }
}