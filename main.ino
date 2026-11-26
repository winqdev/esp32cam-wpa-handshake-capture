/*
 * ESP32-CAM WiFi Handshake Sniffer v13
 * 
 * Changes from v12:
 *  - Download feature REMOVED (use the SD card directly)
 *  - SSE push updates instead of 3s polling (much lighter + instant)
 *  - Page state updates the moment EAPOL arrives
 *  - Full 802.11 frames + beacon capture for aircrack-ng
 */

#include <Arduino.h>
#include <WiFi.h>
#include <AsyncTCP.h>
#include <ESPAsyncWebServer.h>
#include "esp_wifi.h"
#include "FS.h"
#include "SD.h"
#include "SPI.h"

#define SD_SCK   14
#define SD_MISO   2
#define SD_MOSI  15
#define SD_CS    13
#define LED_PIN   4

#define AP_SSID "esp-sniff"
#define AP_PASS "sniff1234"
#define AP_CH   1

#define MAX_NETS   40
#define BUF_SIZE   32
#define MAX_80211  512
#define TIMEOUT_MS 180000UL

enum State { IDLE, CAPTURING, DONE, STOPPED };
volatile State state = IDLE;

struct Net { uint8_t bssid[6]; char ssid[33]; int ch; int rssi; };
Net nets[MAX_NETS];
int netCount = 0;

struct Pkt {
  uint8_t data[MAX_80211];
  uint16_t len;
  uint32_t sec, usec;
  uint8_t msg;
};

Pkt pbuf[BUF_SIZE];
volatile int ph = 0, pt = 0;
portMUX_TYPE pmx = portMUX_INITIALIZER_UNLOCKED;
volatile uint32_t dropped = 0;

uint8_t targetBssid[6] = {0};
int      targetCh = 0;
String   targetSsid, targetFile;
File     capFile;
bool     fileOpen = false;
bool     beaconSaved = false;
unsigned long captureStart = 0;
unsigned long lastFlush = 0;

volatile uint32_t eapolTotal = 0;
volatile uint8_t  msgs = 0;
volatile bool     handshakeDone = false;
volatile bool     dirty = true;

volatile bool startPending = false;
uint8_t pendingBssid[6];
int pendingCh = 0;
String pendingSsid;

AsyncWebServer   server(80);
AsyncEventSource events("/events");

// ---------- utils ----------
String macStr(const uint8_t* m) {
  char b[18];
  sprintf(b, "%02X:%02X:%02X:%02X:%02X:%02X",
          m[0], m[1], m[2], m[3], m[4], m[5]);
  return String(b);
}
String macHex(const uint8_t* m) {
  char b[13];
  sprintf(b, "%02X%02X%02X%02X%02X%02X",
          m[0], m[1], m[2], m[3], m[4], m[5]);
  return String(b);
}
bool parseMac(const char* s, uint8_t* o) {
  unsigned int v[6];
  if (sscanf(s, "%x:%x:%x:%x:%x:%x",
             &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]) != 6) return false;
  for (int i = 0; i < 6; i++) o[i] = (uint8_t)v[i];
  return true;
}
String sanitize(const char* in) {
  String r;
  for (int i = 0; in[i]; i++) {
    char c = in[i];
    if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
        (c >= '0' && c <= '9') || c == '-' || c == '_') r += c;
    else if (c == ' ') r += '_';
  }
  if (r.length() == 0) r = "target";
  if (r.length() > 16) r = r.substring(0, 16);
  return r;
}

struct PcapHdr { uint32_t magic; uint16_t vmaj, vmin; int32_t tz; uint32_t sig, snap, net; } __attribute__((packed));
struct PktHdr  { uint32_t sec, usec, incl, orig; } __attribute__((packed));

// ---------- SSE push ----------
void pushStatus() {
  if (events.count() == 0) return;
  const char* ns = "IDLE";
  if (state == CAPTURING) ns = "CAPTURING";
  else if (state == DONE) ns = "DONE";
  else if (state == STOPPED) ns = "STOPPED";

  char j[256];
  snprintf(j, sizeof(j),
    "{\"state\":\"%s\",\"eapol\":%lu,\"msgs\":%u,"
    "\"target\":\"%s\",\"file\":\"%s\"}",
    ns,
    (unsigned long)eapolTotal,
    (unsigned)msgs,
    (state == IDLE) ? "" : macStr(targetBssid).c_str(),
    (state == DONE || state == STOPPED) ? targetFile.c_str() : ""
  );
  events.send(j, "status", millis());
}

// ---------- sniffer callback ----------
void sniffer(void* b, wifi_promiscuous_pkt_type_t) {
  if (state != CAPTURING) return;
  wifi_promiscuous_pkt_t* p = (wifi_promiscuous_pkt_t*)b;
  int len = p->rx_ctrl.sig_len;
  if (len < 28 || len > MAX_80211) return;
  const uint8_t* f = p->payload;
  int n = len - 4;

  uint8_t fc0 = f[0], fc1 = f[1];
  uint8_t type = (fc0 >> 2) & 3;
  uint8_t subtype = (fc0 >> 4) & 0xF;

  // beacon (once, for aircrack-ng ESSID)
  if (type == 0 && subtype == 8) {
    const uint8_t* bssid = f + 16;
    if (memcmp(bssid, targetBssid, 6) == 0 && !beaconSaved) {
      portENTER_CRITICAL(&pmx);
      int nx = (ph + 1) % BUF_SIZE;
      if (nx != pt) {
        Pkt& x = pbuf[ph];
        x.len = n > MAX_80211 ? MAX_80211 : n;
        memcpy(x.data, f, x.len);
        unsigned long us = micros();
        x.sec = us / 1000000UL;
        x.usec = us % 1000000UL;
        x.msg = 0;
        ph = nx;
        beaconSaved = true;
        dirty = true;
      }
      portEXIT_CRITICAL(&pmx);
    }
    return;
  }

  if (type != 2) return;
  bool toDS = fc1 & 1, fromDS = fc1 & 2;
  if (toDS && fromDS) return;

  int hdr = (subtype == 8) ? 26 : ((subtype == 0) ? 24 : -1);
  if (hdr < 0 || n < hdr + 8) return;

  const uint8_t *a1 = f + 4, *a2 = f + 10;
  const uint8_t* bssid;
  if (toDS && !fromDS)      bssid = a1;
  else if (fromDS && !toDS) bssid = a2;
  else return;
  if (memcmp(bssid, targetBssid, 6) != 0) return;

  const uint8_t* llc = f + hdr;
  if (llc[0] != 0xAA || llc[1] != 0xAA || llc[2] != 0x03) return;
  if (((llc[6] << 8) | llc[7]) != 0x888E) return;
  const uint8_t* e = llc + 8;
  int elen = n - hdr - 8;
  if (elen < 7 || e[1] != 3) return;

  uint16_t ki = (e[5] << 8) | e[6];
  bool ack = ki & 0x80, mic = ki & 0x100, sec = ki & 0x200;
  int m = ack && !mic ? 1 : (!ack && mic && !sec ? 2 : (ack && mic ? 3 : (!ack && mic && sec ? 4 : 0)));
  if (m == 0) return;

  eapolTotal++;
  msgs |= (1 << (m - 1));
  if ((msgs & 3) == 3 || (msgs & 6) == 6) handshakeDone = true;

  portENTER_CRITICAL(&pmx);
  int nx = (ph + 1) % BUF_SIZE;
  if (nx != pt) {
    Pkt& x = pbuf[ph];
    x.len = n;
    memcpy(x.data, f, n);
    unsigned long us = micros();
    x.sec = us / 1000000UL;
    x.usec = us % 1000000UL;
    x.msg = m;
    ph = nx;
    dirty = true;
  } else {
    dropped++;
  }
  portEXIT_CRITICAL(&pmx);
}

// ---------- drain buffer to SD ----------
void drainBuffer() {
  if (!fileOpen) return;
  while (true) {
    Pkt e; bool got = false;
    portENTER_CRITICAL(&pmx);
    if (ph != pt) { e = pbuf[pt]; pt = (pt + 1) % BUF_SIZE; got = true; }
    portEXIT_CRITICAL(&pmx);
    if (!got) break;
    PktHdr h = {e.sec, e.usec, e.len, e.len};
    capFile.write((uint8_t*)&h, sizeof(h));
    capFile.write(e.data, e.len);
    if (e.msg == 0) Serial.printf("  beacon saved (%u bytes)\n", e.len);
    else             Serial.printf("  M%d saved (%u bytes)\n", e.msg, e.len);
  }
}

// ---------- start / stop ----------
void doStart() {
  memcpy(targetBssid, pendingBssid, 6);
  targetCh = pendingCh;
  targetSsid = pendingSsid;

  msgs = 0; eapolTotal = 0; handshakeDone = false; beaconSaved = false;
  ph = pt = 0; dropped = 0;

  String s = sanitize(targetSsid.length() ? targetSsid.c_str() : "target");
  targetFile = "/" + s + "_" + macHex(targetBssid) + ".pcap";

  bool isNew = !SD.exists(targetFile.c_str());
  capFile = SD.open(targetFile.c_str(), FILE_APPEND);
  if (!capFile) { state = IDLE; Serial.println("SD open FAILED"); return; }
  if (isNew || capFile.size() == 0) {
    PcapHdr h = {0xa1b2c3d4, 2, 4, 0, 0, 65535, 105};
    capFile.write((uint8_t*)&h, sizeof(h));
  }
  fileOpen = true;

  if (WiFi.channel() != targetCh) {
    esp_wifi_set_channel(targetCh, WIFI_SECOND_CHAN_NONE);
    delay(200);
  }
  if (WiFi.getMode() == WIFI_MODE_AP || WiFi.getMode() == WIFI_MODE_APSTA) {
    wifi_config_t cfg;
    esp_wifi_get_config(WIFI_IF_AP, &cfg);
    cfg.ap.channel = targetCh;
    cfg.ap.beacon_interval = 500;
    esp_wifi_set_config(WIFI_IF_AP, &cfg);
    delay(100);
    esp_wifi_set_channel(targetCh, WIFI_SECOND_CHAN_NONE);
  }

  wifi_promiscuous_filter_t filt = {
    WIFI_PROMIS_FILTER_MASK_MGMT | WIFI_PROMIS_FILTER_MASK_DATA
  };
  esp_wifi_set_promiscuous_filter(&filt);
  esp_wifi_set_promiscuous_rx_cb(sniffer);
  esp_wifi_set_promiscuous(true);
  esp_wifi_set_ps(WIFI_PS_NONE);

  state = CAPTURING;
  captureStart = millis();
  lastFlush = captureStart;
  Serial.printf("START %s ch%d -> %s\n",
                macStr(targetBssid).c_str(), targetCh, targetFile.c_str());
  pushStatus();
}

void doStop(State endState) {
  if (!fileOpen) { state = IDLE; return; }
  state = endState;
  drainBuffer();
  capFile.flush();
  capFile.close();
  fileOpen = false;
  esp_wifi_set_promiscuous(false);
  const char* n = (endState == DONE) ? "DONE" : "STOPPED";
  Serial.printf("%s %s (eapol=%lu msgs=0x%02X)\n",
                n, targetFile.c_str(), eapolTotal, msgs);
  pushStatus();
}

// ---------- HTML page ----------
const char PAGE[] PROGMEM = R"HTML(<!DOCTYPE html><html><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ESP32 Sniffer</title><style>
body{font-family:monospace;max-width:460px;margin:14px auto;padding:0 12px;background:#111;color:#ddd}
h2{font-size:14px;color:#4fc3f7;margin:14px 0 6px}
.card{background:#1a1a1a;border:1px solid #333;padding:10px;border-radius:4px;margin-bottom:10px;font-size:13px}
select{width:100%;padding:6px;background:#222;color:#ddd;border:1px solid #444;font-family:inherit;border-radius:3px;margin-bottom:8px}
button{padding:6px 12px;margin-right:4px;background:#1976d2;color:#fff;border:0;border-radius:3px;font-family:inherit;cursor:pointer;font-size:13px}
button.red{background:#c62828}button:disabled{background:#333;color:#666;cursor:not-allowed}
.st{padding:10px;border-radius:4px;text-align:center;font-weight:bold;margin-bottom:10px}
.s-idle{background:#333}.s-capturing{background:#ef6c00;color:#000}
.s-done{background:#2e7d32}.s-stopped{background:#c62828}
.m{display:inline-block;width:34px;padding:4px;margin:2px;border-radius:3px;text-align:center;font-weight:bold;background:#333;color:#666}
.m.on{background:#2e7d32;color:#fff}
.fname{color:#6ee7b7;word-break:break-all;font-size:12px;margin-top:6px}
</style></head><body>
<h2>Handshake Sniffer</h2>
<div class="card">
  <div id="st" class="st s-idle">IDLE</div>
  <div style="text-align:center">
    <span class="m" id="m1">M1</span><span class="m" id="m2">M2</span>
    <span class="m" id="m3">M3</span><span class="m" id="m4">M4</span>
  </div>
  <div id="info" style="color:#888;font-size:12px;text-align:center;margin-top:6px"></div>
  <div id="fname" class="fname"></div>
</div>
<div class="card">
  <select id="sel"></select>
  <button id="bs" onclick="start()">Start</button>
  <button id="bt" class="red" onclick="stop()">Stop</button>
</div>
<script>
let bssid=null, ch=null, ssid='', es=null;
async function j(u){try{return await(await fetch(u)).json()}catch(e){return null}}
async function init(){
  const n = await j('/api/nets') || [];
  const s = document.getElementById('sel');
  s.innerHTML='<option value="">-- pick target --</option>';
  for(const x of n){
    const o=document.createElement('option');
    o.value=x.bssid+'|'+x.ch+'|'+encodeURIComponent(x.ssid||'');
    o.textContent=(x.ssid||'(hidden)')+' '+x.bssid+' ch'+x.ch+' '+x.rssi+'dBm';
    s.appendChild(o);
  }
  s.onchange=()=>{
    const p=s.value.split('|'); if(!p[0]){bssid=null;return}
    bssid=p[0]; ch=parseInt(p[1]); ssid=decodeURIComponent(p[2]||'');
  };
  connectSSE();
}
function connectSSE(){
  if(es) es.close();
  es = new EventSource('/events');
  es.addEventListener('status', e => {
    try { update(JSON.parse(e.data)); } catch(err){}
  });
  es.onerror = () => { setTimeout(connectSSE, 2000); };
}
function update(s){
  const el=document.getElementById('st');
  el.className='st s-'+s.state.toLowerCase();
  el.textContent=s.state;
  document.getElementById('m1').className='m'+(s.msgs&1?' on':'');
  document.getElementById('m2').className='m'+(s.msgs&2?' on':'');
  document.getElementById('m3').className='m'+(s.msgs&4?' on':'');
  document.getElementById('m4').className='m'+(s.msgs&8?' on':'');
  document.getElementById('info').textContent =
    s.state==='CAPTURING' ? 'eapol:'+s.eapol+' target:'+s.target : '';
  document.getElementById('fname').textContent =
    (s.state==='DONE'||s.state==='STOPPED') && s.file ? 'Saved: '+s.file : '';
  document.getElementById('bs').disabled = (s.state==='CAPTURING');
  document.getElementById('bt').disabled = (s.state!=='CAPTURING');
}
async function start(){
  if(!bssid){alert('pick a target');return}
  if(!confirm('Start capture on '+bssid+' ch'+ch+'?'))return;
  const r=await j('/api/start?bssid='+bssid+'&ch='+ch+'&ssid='+encodeURIComponent(ssid));
  if(r&&r.msg) console.log(r.msg);
}
async function stop(){ await j('/api/stop'); }
init();
</script></body></html>)HTML";

// ---------- HTTP handlers ----------
void onRoot(AsyncWebServerRequest *req) { req->send_P(200, "text/html", PAGE); }
void onCaptive(AsyncWebServerRequest *req) {
  req->redirect("http://" + WiFi.softAPIP().toString() + "/");
}
void onNets(AsyncWebServerRequest *req) {
  String j = "["; bool first = true;
  for (int i = 0; i < netCount; i++) {
    if (!first) j += ","; first = false;
    j += "{\"ssid\":\"" + String(nets[i].ssid) + "\",";
    j += "\"bssid\":\"" + macStr(nets[i].bssid) + "\",";
    j += "\"ch\":" + String(nets[i].ch) + ",";
    j += "\"rssi\":" + String(nets[i].rssi) + "}";
  }
  j += "]";
  req->send(200, "application/json", j);
}
void onStart(AsyncWebServerRequest *req) {
  if (state == CAPTURING) { req->send(400, "application/json", "{\"msg\":\"busy\"}"); return; }
  if (!req->hasParam("bssid") || !req->hasParam("ch")) { req->send(400); return; }
  uint8_t b[6];
  if (!parseMac(req->getParam("bssid")->value().c_str(), b)) {
    req->send(400, "application/json", "{\"msg\":\"bad bssid\"}"); return;
  }
  memcpy(pendingBssid, b, 6);
  pendingCh = req->getParam("ch")->value().toInt();
  if (pendingCh < 1 || pendingCh > 13) pendingCh = 1;
  pendingSsid = req->hasParam("ssid") ? req->getParam("ssid")->value() : "";
  startPending = true;
  req->send(200, "application/json", "{\"msg\":\"starting\"}");
}
void onStop(AsyncWebServerRequest *req) {
  if (state == CAPTURING) doStop(handshakeDone ? DONE : STOPPED);
  req->send(200, "application/json", "{\"msg\":\"stopped\"}");
}

// ---------- setup ----------
void setup() {
  pinMode(LED_PIN, OUTPUT);
  digitalWrite(LED_PIN, LOW);

  Serial.begin(115200);
  delay(1500);
  Serial.println();
  Serial.println("=== ESP32-CAM Sniffer v13 ===");
  Serial.println();

  SPI.begin(SD_SCK, SD_MISO, SD_MOSI, SD_CS);
  if (SD.begin(SD_CS, SPI)) Serial.printf("SD: %llu MB\n", SD.cardSize() / (1024ULL * 1024ULL));
  else                      Serial.println("SD: FAIL");

  WiFi.persistent(false);
  WiFi.setSleep(false);

  WiFi.mode(WIFI_AP);
  WiFi.disconnect();
  int n = WiFi.scanNetworks(false, false);
  netCount = 0;
  for (int i = 0; i < n && netCount < MAX_NETS; i++) {
    memcpy(nets[netCount].bssid, WiFi.BSSID(i), 6);
    WiFi.SSID(i).toCharArray(nets[netCount].ssid, 33);
    nets[netCount].ch = WiFi.channel(i);
    nets[netCount].rssi = WiFi.RSSI(i);
    netCount++;
  }
  WiFi.scanDelete();
  Serial.printf("Found %d networks\n", netCount);

  WiFi.softAP(AP_SSID, AP_PASS, AP_CH);
  delay(300);

  wifi_config_t cfg;
  esp_wifi_get_config(WIFI_IF_AP, &cfg);
  cfg.ap.beacon_interval = 500;
  esp_wifi_set_config(WIFI_IF_AP, &cfg);

  Serial.printf("AP:  %s / %s\n", AP_SSID, AP_PASS);
  Serial.printf("URL: http://%s\n", WiFi.softAPIP().toString().c_str());
  esp_wifi_set_ps(WIFI_PS_NONE);

  // SSE endpoint
  events.onConnect([](AsyncEventSourceClient *client){
    pushStatus();
  });
  server.addHandler(&events);

  server.on("/",                    onRoot);
  server.on("/api/nets",            onNets);
  server.on("/api/start",           onStart);
  server.on("/api/stop",            onStop);
  server.on("/generate_204",        onCaptive);
  server.on("/hotspot-detect.html", onCaptive);
  server.on("/connecttest.txt",     onCaptive);
  server.on("/ncsi.txt",            onCaptive);
  server.begin();

  Serial.println("Ready. Not capturing.\n");
}

// ---------- loop ----------
void loop() {
  if (startPending) {
    startPending = false;
    if (state != CAPTURING) doStart();
  }

  if (state == CAPTURING) {
    drainBuffer();

    if (handshakeDone) {
      doStop(DONE);
    } else if (millis() - captureStart > TIMEOUT_MS) {
      doStop(STOPPED);
    } else {
      if (millis() - lastFlush > 5000) {
        lastFlush = millis();
        if (fileOpen) capFile.flush();
      }
      // periodic push during capture so eapol counter feels live
      static unsigned long lastTick = 0;
      if (millis() - lastTick > 500) { lastTick = millis(); dirty = true; }
    }
  }

  // Push SSE only when something actually changed (or heartbeat)
  static unsigned long lastPush = 0;
  if (dirty && millis() - lastPush > 150) {
    lastPush = millis();
    dirty = false;
    pushStatus();
  }

  delay(2);
}
