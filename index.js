require('dotenv').config();
const axios = require('axios');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const spreadsheetId = process.env.SPREADSHEET_ID;


const today = new Date().toISOString().split('T')[0];


const dataDir = path.join(process.cwd(), "data");
if (!fs.existsSync(dataDir)) {
    fs.mkdirSync(dataDir);
}


const todayJsonFile = path.join(dataDir, `${today}.json`);
const dbFile = path.join(dataDir, "db.json");
const filesInfoFile = path.join(dataDir, "files.json");



function parseLine(line) {
    const parts = line.split('•');
    if (parts.length >= 7) {
        const [id, host, stats, score, ports, geo, ip] = parts;
        const tcpMatch = ports.match(/TCP:(\d+)/i);
        const udpMatch = ports.match(/UDP:(\d+)/i);

        const tcpPort = tcpMatch ? parseInt(tcpMatch[1], 10) : null;
        const udpPort = udpMatch ? parseInt(udpMatch[1], 10) : null;
        const port = tcpPort || udpPort || null;

        const geoParts = geo.split('~');
        const shortCountry = geoParts[0]?.trim() || '';
        const countryName = geoParts[1]?.trim() || '';
        const locationName = geoParts[2]?.trim() || '';

        return {
            hostname: host,
            ip: ip,
            port: port,
            tcpPort: tcpPort,
            udpPort: udpPort,
            ports: {
                tcp: tcpPort !== null,
                udp: udpPort !== null
            },
            info: stats,
            info2: geo,
            location: {
                country: countryName,
                short: shortCountry,
                name: locationName
            },
            id: id,
            key: `${ip}:${port}`
        };
    } else {
        console.debug(`Line did not match: ${line}`);
        return null;
    }
}

const KEY = Buffer.from(process.env.AES_KEY, 'utf8');
const IV = Buffer.from(process.env.AES_IV, 'utf8');

const HOSTS = (process.env.HOSTS || 'giamping.com,direct.giamping.com')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
const PATH_URI = process.env.PATH_URI || '/repository/zrequestandroid.php';
const UA = process.env.USER_AGENT || 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36 Edg/148.0.0.0';

const PACKAGE = process.env.PACKAGE || 'com.giamping.sevpn';
const VERSION = process.env.VERSION || '20261202';
const MOBILE = process.env.MOBILE || '';
const ADSIDS = process.env.ADSIDS || '';
const DEVICE_UUID = process.env.DEVICE_UUID;
const DEVICE_HASHED = process.env.DEVICE_HASHED;
const OFFUUID = process.env.OFFUUID || '';
const OFFHASHED = process.env.OFFHASHED || '';
const PACKAGE_SIGNATURE = process.env.PACKAGE_SIGNATURE || '';
const ORDERID = process.env.ORDERID || '';
const WORKERS_GIST_URL = process.env.WORKERS_GIST_URL || 'https://gist.github.com/mastervnc/9cee792c26b3239175148e1a06b5640b/raw/kerberos';
const WORKERS_FALLBACK_URL = (process.env.WORKERS_FALLBACK_URL || 'https://divine-voice-8a97.lucky-poetry-809f.workers.dev').replace(/\/+$/, '');
const DOH_FALLBACK = process.env.DOH_FALLBACK !== 'false';
const REQUEST_TIMEOUT_MS = parseInt(process.env.REQUEST_TIMEOUT_MS || '45000', 10);

const md5 = (s) => crypto.createHash('md5').update(s, 'utf8').digest('hex');

function encryptAes(plaintext) {
    const cipher = crypto.createCipheriv('aes-256-cbc', KEY, IV);
    const ct = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    return ct.toString('base64').replace(/\+/g, 'CRYPTO');
}

function decryptAes(b64) {
    const clean = b64.trim().replace(/CRYPTO/g, '+');
    const ct = Buffer.from(clean, 'base64');
    const decipher = crypto.createDecipheriv('aes-256-cbc', KEY, IV);
    return Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
}

function buildParams(uuid, hashed, offuuid, offhashed) {
    return (
        `&unixtime=${Date.now()}` +
        `&uuid=${uuid}` +
        `&hashed=${hashed}` +
        `&package=${PACKAGE}` +
        `&version=${VERSION}` +
        `&mobile=${MOBILE}` +
        `&adsids=${ADSIDS}` +
        `&offuuid=${offuuid}` +
        `&offhashed=${offhashed}` +
        `&signature=${PACKAGE_SIGNATURE}`
    );
}

function buildPlaintext(note, uuid, hashed, offuuid, offhashed) {
    return `magicnum=1&${buildParams(uuid, hashed, offuuid, offhashed)}&orderid=${ORDERID}&note=${note}`;
}

const https = require('https');
const dns = require('dns');

const dohCache = new Map();
const DOH_ENDPOINTS = ['https://1.1.1.1/dns-query', 'https://8.8.8.8/dns-query'];

function queryDohEndpoint(endpoint, hostname) {
    return new Promise((resolve) => {
        const url = new URL(endpoint);
        url.searchParams.set('name', hostname);
        url.searchParams.set('type', 'A');
        const req = https.request(
            url,
            {
                method: 'GET',
                headers: { Accept: 'application/dns-json', 'User-Agent': UA },
                timeout: 5000,
            },
            (res) => {
                const chunks = [];
                res.on('data', (c) => chunks.push(c));
                res.on('end', () => {
                    try {
                        const json = JSON.parse(Buffer.concat(chunks).toString('utf8'));
                        const answer = (json.Answer || []).find((a) => a.type === 1 && a.data);
                        resolve(answer ? answer.data : null);
                    } catch {
                        resolve(null);
                    }
                });
            }
        );
        req.on('timeout', () => {
            req.destroy();
            resolve(null);
        });
        req.on('error', () => resolve(null));
        req.end();
    });
}

async function resolveWithDoH(hostname) {
    if (dohCache.has(hostname)) return dohCache.get(hostname);
    for (const endpoint of DOH_ENDPOINTS) {
        const ip = await queryDohEndpoint(endpoint, hostname);
        if (ip && ip !== '127.0.0.1' && ip !== '::1') {
            dohCache.set(hostname, ip);
            return ip;
        }
    }
    return null;
}

function customLookup(hostname, options, callback) {
    const opts = typeof options === 'function' ? {} : (options || {});
    const cb = typeof options === 'function' ? options : callback;
    dns.lookup(hostname, opts, async (err, address, family) => {
        const firstAddr = Array.isArray(address) ? address[0]?.address : address;
        const isSinkholed = !err && (firstAddr === '127.0.0.1' || firstAddr === '::1');
        if (!err && firstAddr && !isSinkholed) {
            return cb(null, address, family);
        }
        if (DOH_FALLBACK) {
            const dohIp = await resolveWithDoH(hostname);
            if (dohIp) {
                if (opts.all) {
                    return cb(null, [{ address: dohIp, family: 4 }]);
                }
                return cb(null, dohIp, 4);
            }
        }
        return cb(err || new Error(`DNS lookup sinkholed (${firstAddr})`), address, family);
    });
}

function httpGetUrl(targetUrl, timeoutMs, signal, redirectsLeft = 5) {
    return new Promise((resolve) => {
        if (signal?.aborted) {
            return resolve({ status: 0, body: '', error: 'aborted' });
        }
        let parsed;
        try {
            parsed = new URL(targetUrl);
        } catch (e) {
            return resolve({ status: 0, body: '', error: e.message });
        }
        const options = {
            host: parsed.hostname,
            port: parsed.port || 443,
            path: `${parsed.pathname}${parsed.search}`,
            method: 'GET',
            headers: { 'User-Agent': UA, Accept: '*/*' },
            lookup: customLookup,
            timeout: timeoutMs,
        };
        let settled = false;
        const finish = (res) => {
            if (settled) return;
            settled = true;
            signal?.removeEventListener('abort', onAbort);
            resolve(res);
        };
        const req = https.request(options, (res) => {
            const loc = res.headers.location;
            if (res.statusCode >= 300 && res.statusCode < 400 && loc && redirectsLeft > 0) {
                res.resume();
                const nextUrl = new URL(loc, targetUrl).toString();
                return finish(httpGetUrl(nextUrl, timeoutMs, signal, redirectsLeft - 1));
            }
            const chunks = [];
            res.on('data', (c) => chunks.push(c));
            res.on('end', () =>
                finish({ status: res.statusCode, body: Buffer.concat(chunks).toString('utf8').trim() })
            );
        });
        const onAbort = () => {
            req.destroy();
            finish({ status: 0, body: '', error: 'aborted' });
        };
        signal?.addEventListener('abort', onAbort, { once: true });
        req.on('timeout', () => {
            req.destroy();
            finish({ status: 0, body: '', error: 'timeout' });
        });
        req.on('error', (e) => finish({ status: 0, body: '', error: e.message }));
        req.end();
    });
}

async function fetchWorkersBaseUrl() {
    if (!WORKERS_GIST_URL) return WORKERS_FALLBACK_URL;
    const url = `${WORKERS_GIST_URL}?v=${md5(crypto.randomUUID())}`;
    const { status, body } = await httpGetUrl(url, 10000);
    const clean = (body || '').trim().replace(/\/+$/, '');
    if (status >= 200 && status < 300 && /^https?:\/\//i.test(clean)) {
        return clean;
    }
    return WORKERS_FALLBACK_URL;
}

function tryDecryptJson(body) {
    if (!body || body.length <= 50) return null;
    try {
        const text = decryptAes(body);
        const obj = JSON.parse(text);
        if (obj && typeof obj === 'object') return { text, obj };
    } catch {
        // Not a valid encrypted JSON payload (e.g., error HTML or rotated key)
    }
    return null;
}

async function request(note, uuid, hashed, offuuid, offhashed) {
    const message = encryptAes(buildPlaintext(note, uuid, hashed, offuuid, offhashed));
    const workersPromise = fetchWorkersBaseUrl();
    const primaryHost = HOSTS[0] || 'giamping.com';
    const secondaryHost = HOSTS[1] || 'direct.giamping.com';

    const legs = [
        { delayMs: 0, label: primaryHost, getUrl: async () => `https://${primaryHost}${PATH_URI}?message=${message}` },
        { delayMs: 5000, label: 'workers', getUrl: async () => `${await workersPromise}/?message=${message}` },
        ...(secondaryHost !== primaryHost
            ? [{ delayMs: 10000, label: secondaryHost, getUrl: async () => `https://${secondaryHost}${PATH_URI}?message=${message}` }]
            : []),
    ];

    const controller = new AbortController();
    const timers = [];

    return new Promise((resolve) => {
        let remaining = legs.length;
        let resolved = false;
        let fallbackResult = { host: null, body: '', decrypted: null, lastStatus: 0, lastBody: '', lastError: '' };

        const done = (result) => {
            if (resolved) return;
            resolved = true;
            timers.forEach(clearTimeout);
            controller.abort();
            resolve(result);
        };

        for (const leg of legs) {
            const timer = setTimeout(async () => {
                if (resolved || controller.signal.aborted) return;
                const url = await leg.getUrl();
                const { status, body, error } = await httpGetUrl(url, REQUEST_TIMEOUT_MS, controller.signal);
                const decrypted = tryDecryptJson(body);
                if (decrypted) {
                    return done({ host: leg.label, body, decrypted });
                }
                if (body.length > 50 && !fallbackResult.body) {
                    fallbackResult = { host: leg.label, body, decrypted: null, lastStatus: status, lastBody: body, lastError: error || '' };
                } else if (body || error) {
                    fallbackResult.host = fallbackResult.host || leg.label;
                    fallbackResult.lastStatus = status;
                    fallbackResult.lastBody = body.slice(0, 120);
                    fallbackResult.lastError = error || '';
                }
                remaining -= 1;
                if (remaining === 0) {
                    done(fallbackResult);
                }
            }, leg.delayMs);
            timers.push(timer);
        }
    });
}

async function fetchData() {
    try {
        const uuid = DEVICE_UUID || crypto.randomUUID();
        const hashed = DEVICE_HASHED || md5(uuid);
        const offuuid = OFFUUID || crypto.randomUUID();
        const offhashed = OFFHASHED || md5(offuuid);
        console.info(`Fetching data using 20261202 staggered requests...`);
        const { host, body, decrypted, lastStatus, lastBody, lastError } = await request('RELOADLIST', uuid, hashed, offuuid, offhashed);
        if (!body) {
            const detail = lastBody ? ` (${host}: HTTP ${lastStatus} ${JSON.stringify(lastBody)})` : (lastError ? ` (${host}: ${lastError})` : '');
            throw new Error(`All hosts returned empty or rejected response${detail}`);
        }

        const obj = decrypted ? decrypted.obj : JSON.parse(decryptAes(body));
        const serversse = obj.serversse || "";
        const serversgp = obj.serversgp || "";
        const combined = `${serversse}\n${serversgp}`;
        // fs.writeFileSync(path.join(process.cwd(), 'body.md'), String(body), 'utf-8');
        // fs.writeFileSync(path.join(process.cwd(), 'decryptedText.md'), String(decryptedText), 'utf-8');
        // fs.writeFileSync(path.join(process.cwd(), 'obj.md'), JSON.stringify(obj, null, 2), 'utf-8');
        // fs.writeFileSync(path.join(process.cwd(), 'serversse.md'), String(serversse), 'utf-8');
        // fs.writeFileSync(path.join(process.cwd(), 'serversgp.md'), String(serversgp), 'utf-8');
        // fs.writeFileSync(path.join(process.cwd(), 'combined.md'), String(combined), 'utf-8');
        return combined.split('\n');
    } catch (error) {
        console.error(`Error fetching data: ${error.message}`);
        return [];
    }
}


function saveDataToJson(data, filePath) {
    console.info(`Saving data to file: ${filePath}`);
    fs.writeFileSync(filePath, JSON.stringify(data, null, 0), 'utf-8');
}


function updateDb(ipPortList, dbFile) {
    let existingData = [];
    if (fs.existsSync(dbFile)) {
        existingData = JSON.parse(fs.readFileSync(dbFile, 'utf-8'));
    }

    const updatedData = Array.from(new Set([...existingData, ...ipPortList]));
    console.info(`Updated db.json with ${updatedData.length} unique entries (removed duplicates).`);
    fs.writeFileSync(dbFile, JSON.stringify(updatedData, null, 0), 'utf-8');
}


function updateFilesInfo(dataDir, filesInfoFile) {
    console.info(`Updating files info in ${filesInfoFile}`);
    const fileData = [];

    fs.readdirSync(dataDir).forEach(fileName => {
        if (fileName.endsWith(".json") && fileName !== "db.json" && fileName !== "files.json") {
            const filePath = path.join(dataDir, fileName);
            const fileContent = JSON.parse(fs.readFileSync(filePath, 'utf-8'));
            const uniqueIps = new Set(fileContent.map(entry => entry.key)).size;
            const byteSize = fs.statSync(filePath).size;
            const creationTime = fs.statSync(filePath).ctimeMs;

            fileData.push({
                name: fileName,
                sstpCount: uniqueIps,
                byteSize,
                creationTime
            });
        }
    });


    fileData.sort((a, b) => a.creationTime - b.creationTime);
    fileData.forEach(entry => delete entry.creationTime);

    fs.writeFileSync(filesInfoFile, JSON.stringify(fileData, null, 0), 'utf-8');
    console.info(`files.json updated with ${fileData.length} entries.`);
}

(async function main() {
    const lines = await fetchData();
    const parsedData = lines
        .filter(line => line.includes("SESSIONS"))
        .map(line => parseLine(line))
        .filter(data => data !== null);


    saveDataToJson(parsedData, todayJsonFile);

    const ipPortList = parsedData.map(entry => entry.key);
    updateDb(ipPortList, dbFile);


    updateFilesInfo(dataDir, filesInfoFile);

})();
