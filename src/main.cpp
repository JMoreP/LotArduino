#include <Arduino.h>
#include <ArduinoJson.h>
#include <DallasTemperature.h>
#include <HTTPClient.h>
#include <OneWire.h>
#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <math.h>
#include <time.h>

#include "secrets.h"

// ============================================================================
// Pines físicos validados (DOIT ESP32 DEVKIT V1)
// ============================================================================
constexpr uint8_t PIN_DS18B20 = 14; // GPIO 14 (D14)
constexpr uint8_t PIN_HUMEDAD =
    34; // GPIO 34 (D34 - ADC1_CH6, compatible con Wi-Fi)

// ============================================================================
// Calibración del sensor capacitivo de humedad del suelo v1.2 (ADC 12 bits)
// ============================================================================
constexpr int ADC_SECO = 2542; // 0% humedad (calibrado al aire)
constexpr int ADC_AGUA = 1246; // 100% humedad (calibrado en agua)
constexpr int MUESTRAS_ADC = 10;

// ============================================================================
// Intervalos de operación (milisegundos)
// ============================================================================
constexpr unsigned long DELAY_PRIMERA_LECTURA_MS =
    5000UL; // 5 s tras conectar Wi-Fi
constexpr unsigned long INTERVALO_HEARTBEAT_MS = 60UL * 1000UL; // 60 segundos
constexpr unsigned long INTERVALO_TELEMETRIA_MS =
    5UL * 60UL * 1000UL; // 5 minutos
constexpr unsigned long INTERVALO_RENOVACION_TOKEN_MS =
    50UL * 60UL * 1000UL; // 50 minutos
constexpr unsigned long COOLDOWN_ALERTA_MS =
    6UL * 60UL * 60UL * 1000UL;                               // 6 horas
constexpr unsigned long INTERVALO_REINTENTO_WIFI_MS = 5000UL; // 5 segundos

// ============================================================================
// Instancias de sensores y estado global
// ============================================================================
OneWire oneWire(PIN_DS18B20);
DallasTemperature sensorTemperatura(&oneWire);

String firebaseIdToken = "";
String firebaseRefreshToken = "";

unsigned long momentoConexionWifiMs = 0;
unsigned long ultimoHeartbeatMs = 0;
unsigned long ultimaTelemetriaMs = 0;
unsigned long ultimoTokenMs = 0;
unsigned long ultimoReintentoWifiMs = 0;

bool wifiEstabaConectado = false;
bool primeraTelemetriaPendiente = false;

bool alertaSecoActiva = false;
unsigned long ultimaAlertaSecoMs = 0;

bool alertaHongoActiva = false;
unsigned long ultimaAlertaHongoMs = 0;

// ============================================================================
// Utilidades de tiempo NTP / ISO-8601 UTC
// ============================================================================
bool horaNtpValida() {
  time_t ahora = time(nullptr);
  return ahora > 1700000000; // Posterior a nov 2023
}

bool sincronizarHoraNTP(uint32_t timeoutMs = 10000) {
  configTime(0, 0, "pool.ntp.org", "time.nist.gov");
  Serial.print("[NTP] Sincronizando hora UTC");

  unsigned long inicio = millis();
  while (millis() - inicio < timeoutMs) {
    if (horaNtpValida()) {
      time_t ahora = time(nullptr);
      struct tm tmUtc;
      gmtime_r(&ahora, &tmUtc);
      char buffer[25];
      strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", &tmUtc);
      Serial.printf(" -> OK (%s)\n", buffer);
      return true;
    }
    delay(250);
    Serial.print(".");
  }

  Serial.println(" -> Pendiente (continuando sincronización en segundo plano)");
  return false;
}

bool obtenerTimestampISO8601(char *destino, size_t tamano) {
  if (!horaNtpValida()) {
    sincronizarHoraNTP(4000);
  }
  time_t ahora = time(nullptr);
  if (ahora <= 1700000000) {
    return false;
  }
  struct tm tmUtc;
  gmtime_r(&ahora, &tmUtc);
  strftime(destino, tamano, "%Y-%m-%dT%H:%M:%SZ", &tmUtc);
  return true;
}

// ============================================================================
// Autenticación anónima en Firebase (Identity Toolkit + Secure Token)
// ============================================================================
bool autenticarAnonimoSignUp() {
  WiFiClientSecure client;
  client.setInsecure();

  HTTPClient http;
  http.setTimeout(10000);

  String url =
      String("https://identitytoolkit.googleapis.com/v1/accounts:signUp?key=") +
      FIREBASE_API_KEY;
  Serial.println("[AUTH] Solicitando sesión anónima en Firebase...");

  if (!http.begin(client, url)) {
    Serial.println("[AUTH] ERROR: No se pudo iniciar conexión HTTPS con "
                   "Identity Toolkit.");
    return false;
  }

  http.addHeader("Content-Type", "application/json");
  int httpCode = http.POST("{\"returnSecureToken\":true}");
  String respuesta = http.getString();
  http.end();

  if (httpCode < 200 || httpCode >= 300) {
    Serial.printf("[AUTH] ERROR HTTP %d al autenticar: %s\n", httpCode,
                  respuesta.c_str());
    return false;
  }

  JsonDocument doc;
  DeserializationError err = deserializeJson(doc, respuesta);
  if (err) {
    Serial.printf("[AUTH] ERROR parseando JSON de autenticación: %s\n",
                  err.c_str());
    return false;
  }

  const char *idToken = doc["idToken"];
  const char *refreshToken = doc["refreshToken"];
  const char *localId = doc["localId"];

  if (!idToken || strlen(idToken) == 0) {
    Serial.println("[AUTH] ERROR: Respuesta sin idToken.");
    return false;
  }

  firebaseIdToken = idToken;
  if (refreshToken) {
    firebaseRefreshToken = refreshToken;
  }
  ultimoTokenMs = millis();

  Serial.printf("[AUTH] Autenticación exitosa (uid: %s).\n",
                localId ? localId : "anon");
  return true;
}

bool renovarTokenFirebase() {
  if (firebaseRefreshToken.isEmpty()) {
    return autenticarAnonimoSignUp();
  }

  WiFiClientSecure client;
  client.setInsecure();

  HTTPClient http;
  http.setTimeout(10000);

  String url = String("https://securetoken.googleapis.com/v1/token?key=") +
               FIREBASE_API_KEY;
  Serial.println("[AUTH] Renovando idToken de Firebase...");

  if (!http.begin(client, url)) {
    return autenticarAnonimoSignUp();
  }

  http.addHeader("Content-Type", "application/x-www-form-urlencoded");
  String body =
      "grant_type=refresh_token&refresh_token=" + firebaseRefreshToken;
  int httpCode = http.POST(body);
  String respuesta = http.getString();
  http.end();

  if (httpCode >= 200 && httpCode < 300) {
    JsonDocument doc;
    if (!deserializeJson(doc, respuesta)) {
      const char *nuevoIdToken = doc["id_token"];
      const char *nuevoRefresh = doc["refresh_token"];
      if (nuevoIdToken && strlen(nuevoIdToken) > 0) {
        firebaseIdToken = nuevoIdToken;
        if (nuevoRefresh) {
          firebaseRefreshToken = nuevoRefresh;
        }
        ultimoTokenMs = millis();
        Serial.println("[AUTH] idToken renovado correctamente.");
        return true;
      }
    }
  }

  Serial.printf(
      "[AUTH] Falló refresh_token (HTTP %d), ejecutando signUp nuevo...\n",
      httpCode);
  return autenticarAnonimoSignUp();
}

bool asegurarTokenValido() {
  if (firebaseIdToken.isEmpty()) {
    return autenticarAnonimoSignUp();
  }
  if (millis() - ultimoTokenMs >= INTERVALO_RENOVACION_TOKEN_MS) {
    return renovarTokenFirebase();
  }
  return true;
}

// ============================================================================
// Cliente REST hacia Cloud Firestore (con reintento automático en 401/403)
// ============================================================================
String construirUrlFirestore(const String &rutaRelativa) {
  return String("https://firestore.googleapis.com/v1/projects/") +
         FIREBASE_PROJECT_ID + "/databases/(default)/documents" + rutaRelativa;
}

bool peticionFirestore(const char *metodo, const String &rutaRelativa,
                       const String &payloadJson) {
  if (!asegurarTokenValido()) {
    return false;
  }

  String url = construirUrlFirestore(rutaRelativa);

  for (int intento = 0; intento < 2; intento++) {
    WiFiClientSecure client;
    client.setInsecure();

    HTTPClient http;
    http.setTimeout(10000);

    if (!http.begin(client, url)) {
      Serial.println("[FIRESTORE] ERROR: No se pudo abrir conexión HTTPS.");
      return false;
    }

    http.addHeader("Content-Type", "application/json");
    http.addHeader("Authorization", "Bearer " + firebaseIdToken);

    int httpCode = -1;
    if (strcmp(metodo, "POST") == 0) {
      httpCode = http.POST(payloadJson);
    } else if (strcmp(metodo, "PATCH") == 0) {
      httpCode = http.PATCH(payloadJson);
    }

    String respuesta = http.getString();
    http.end();

    if (httpCode >= 200 && httpCode < 300) {
      return true;
    }

    if ((httpCode == 401 || httpCode == 403) && intento == 0) {
      Serial.printf(
          "[FIRESTORE] HTTP %d recibido. Renovando token y reintentando...\n",
          httpCode);
      if (!renovarTokenFirebase()) {
        return false;
      }
      continue;
    }

    Serial.printf("[FIRESTORE] ERROR %s %s -> HTTP %d: %s\n", metodo,
                  rutaRelativa.c_str(), httpCode, respuesta.c_str());
    return false;
  }

  return false;
}

// ============================================================================
// Operaciones del contrato de datos lotPlatano
// ============================================================================
bool enviarHeartbeat() {
  char timestampUtc[25];
  if (!obtenerTimestampISO8601(timestampUtc, sizeof(timestampUtc))) {
    Serial.println("[HEARTBEAT] ERROR: Hora NTP aún no disponible.");
    return false;
  }

  JsonDocument doc;
  JsonObject fields = doc["fields"].to<JsonObject>();
  fields["nombre"]["stringValue"] = DEVICE_NAME;
  fields["online"]["booleanValue"] = true;
  fields["lastSeen"]["timestampValue"] = timestampUtc;

  String payload;
  serializeJson(doc, payload);

  String ruta = String("/devices/") + DEVICE_ID +
                "?updateMask.fieldPaths=nombre"
                "&updateMask.fieldPaths=online"
                "&updateMask.fieldPaths=lastSeen";

  bool ok = peticionFirestore("PATCH", ruta, payload);
  if (ok) {
    ultimoHeartbeatMs = millis();
    Serial.printf("[HEARTBEAT] OK -> devices/%s (online=true, lastSeen=%s)\n",
                  DEVICE_ID, timestampUtc);
  }
  return ok;
}

bool crearAlertaFirestore(const char *tipo, const char *severidad,
                          const char *descripcion, const char *recomendacion,
                          const char *timestampUtc) {
  JsonDocument doc;
  JsonObject fields = doc["fields"].to<JsonObject>();
  fields["tipo"]["stringValue"] = tipo;
  fields["severidad"]["stringValue"] = severidad;
  fields["descripcion"]["stringValue"] = descripcion;
  fields["recomendacion"]["stringValue"] = recomendacion;
  fields["leida"]["booleanValue"] = false;
  fields["timestamp"]["timestampValue"] = timestampUtc;

  String payload;
  serializeJson(doc, payload);

  bool ok = peticionFirestore("POST", "/alerts", payload);
  if (ok) {
    Serial.printf("[ALERTA] Creada en /alerts -> tipo=%s (%s): %s\n", tipo,
                  severidad, descripcion);
  }
  return ok;
}

void evaluarYEnviarAlertas(float humedad, float temperatura,
                           bool temperaturaValida, const char *timestampUtc) {
  unsigned long ahora = millis();

  // 1. Histéresis para estrés hídrico:
  //    - Rearma si humedad > 38.0% (se regó) o si pasaron al menos 6 horas.
  //    - Dispara solo si humedad < 35.0% y !alertaSecoActiva.
  if (alertaSecoActiva) {
    if (humedad > 38.0f) {
      alertaSecoActiva = false;
      Serial.printf("[ALERTA] Rearme estres_hidrico: humedad recuperada "
                    "(%.1f%% > 38.0%%).\n",
                    humedad);
    } else if (ahora - ultimaAlertaSecoMs >= COOLDOWN_ALERTA_MS) {
      alertaSecoActiva = false;
      Serial.println("[ALERTA] Rearme estres_hidrico: cumplidas 6 horas desde "
                     "la última alerta.");
    }
  }

  if (humedad < 35.0f && !alertaSecoActiva) {
    char descripcion[140];
    snprintf(
        descripcion, sizeof(descripcion),
        "Humedad del suelo baja (%.1f%%). Posible inicio de estrés hídrico.",
        humedad);

    if (crearAlertaFirestore("estres_hidrico", "preventiva", descripcion,
                             "Activar sector de riego 1 por 45 minutos y "
                             "revisar zona radicular.",
                             timestampUtc)) {
      alertaSecoActiva = true;
      ultimaAlertaSecoMs = ahora;
    }
  } else if (humedad < 35.0f && alertaSecoActiva) {
    Serial.println("[ALERTA] estres_hidrico activa en histéresis (esperando "
                   "humedad > 38.0% o 6 h).");
  }

  // 2. Histéresis para alerta crítica por hongos:
  //    - Rearma si temperatura <= 25.0°C || humedad <= 60.0%, o si pasaron al
  //    menos 6 horas.
  //    - Dispara solo si temperatura > 26.0°C && humedad > 65.0% y
  //    !alertaHongoActiva.
  if (alertaHongoActiva) {
    if ((temperaturaValida && temperatura <= 25.0f) || (humedad <= 60.0f)) {
      alertaHongoActiva = false;
      Serial.println("[ALERTA] Rearme hongo: condiciones normalizadas (temp <= "
                     "25.0°C o hum <= 60.0%).");
    } else if (ahora - ultimaAlertaHongoMs >= COOLDOWN_ALERTA_MS) {
      alertaHongoActiva = false;
      Serial.println(
          "[ALERTA] Rearme hongo: cumplidas 6 horas desde la última alerta.");
    }
  }

  if (temperaturaValida && temperatura > 26.0f && humedad > 65.0f &&
      !alertaHongoActiva) {
    char descripcion[140];
    snprintf(descripcion, sizeof(descripcion),
             "Condiciones críticas para hongos (%.1f°C y %.1f%% de humedad).",
             temperatura, humedad);

    if (crearAlertaFirestore("hongo", "critica", descripcion,
                             "Programar inspección preventiva para Sigatoka "
                             "negra y ventilar lote.",
                             timestampUtc)) {
      alertaHongoActiva = true;
      ultimaAlertaHongoMs = ahora;
    }
  } else if (temperaturaValida && temperatura > 26.0f && humedad > 65.0f &&
             alertaHongoActiva) {
    Serial.println("[ALERTA] hongo activa en histéresis (esperando temp <= "
                   "25.0°C, hum <= 60.0% o 6 h).");
  }
}

// ============================================================================
// Lectura de sensores y envío de telemetría
// ============================================================================
float leerHumedadSuelo(float &adcPromedioOut) {
  long sumaAdc = 0;
  for (int i = 0; i < MUESTRAS_ADC; i++) {
    sumaAdc += analogRead(PIN_HUMEDAD);
    delay(5);
  }
  adcPromedioOut =
      static_cast<float>(sumaAdc) / static_cast<float>(MUESTRAS_ADC);

  float porcentajeCrudo = (static_cast<float>(ADC_SECO) - adcPromedioOut) *
                          100.0f / static_cast<float>(ADC_SECO - ADC_AGUA);
  float porcentajeAcotado = constrain(porcentajeCrudo, 0.0f, 100.0f);
  return roundf(porcentajeAcotado * 10.0f) / 10.0f;
}

void procesarYEnviarTelemetria() {
  // 1. Leer sensores
  sensorTemperatura.requestTemperatures();
  float temperaturaC = sensorTemperatura.getTempCByIndex(0);
  bool temperaturaValida = (temperaturaC != DEVICE_DISCONNECTED_C);

  float adcPromedio = 0.0f;
  float humedadPct = leerHumedadSuelo(adcPromedio);

  Serial.println("--------------------------------------------------");
  if (!temperaturaValida) {
    Serial.println("[SENSORES] ERROR: Sensor DS18B20 desconectado en GPIO 14 "
                   "(D14). Valor -127 °C descartado.");
  } else {
    Serial.printf("[SENSORES] Temperatura: %.2f °C\n", temperaturaC);
  }
  Serial.printf(
      "[SENSORES] Humedad suelo: %.1f%% (ADC prom 10 muestras: %.1f / 4095)\n",
      humedadPct, adcPromedio);

  char timestampUtc[25];
  if (!obtenerTimestampISO8601(timestampUtc, sizeof(timestampUtc))) {
    Serial.println("[TELEMETRIA] ERROR: No se pudo obtener hora UTC válida "
                   "para enviar a Firestore.");
    return;
  }

  // 2. Enviar lectura a /readings solo si la temperatura del DS18B20 es válida
  if (!temperaturaValida) {
    Serial.println("[TELEMETRIA] Envío a /readings omitido para no registrar "
                   "temperatura inválida (-127 °C).");
  } else {
    char bufHumedad[16];
    char bufTemperatura[16];
    snprintf(bufHumedad, sizeof(bufHumedad), "%.1f", humedadPct);
    snprintf(bufTemperatura, sizeof(bufTemperatura), "%.2f", temperaturaC);

    JsonDocument doc;
    JsonObject fields = doc["fields"].to<JsonObject>();
    fields["deviceId"]["stringValue"] = DEVICE_ID;
    fields["humedad"]["doubleValue"] = serialized(bufHumedad);
    fields["temperatura"]["doubleValue"] = serialized(bufTemperatura);
    fields["timestamp"]["timestampValue"] = timestampUtc;

    String payload;
    serializeJson(doc, payload);

    if (peticionFirestore("POST", "/readings", payload)) {
      Serial.printf(
          "[TELEMETRIA] OK -> POST /readings (temp=%s °C, hum=%s%%, ts=%s)\n",
          bufTemperatura, bufHumedad, timestampUtc);
    }
  }

  // 3. Evaluar alertas fitosanitarias automáticas
  evaluarYEnviarAlertas(humedadPct, temperaturaC, temperaturaValida,
                        timestampUtc);
}

// ============================================================================
// Gestión de conexión Wi-Fi
// ============================================================================
void alConectarWiFi() {
  wifiEstabaConectado = true;
  momentoConexionWifiMs = millis();

  Serial.printf("\n[WIFI] Conectado a '%s' | IP: %s | RSSI: %d dBm\n",
                WIFI_SSID, WiFi.localIP().toString().c_str(), WiFi.RSSI());

  sincronizarHoraNTP();
  if (asegurarTokenValido()) {
    enviarHeartbeat();
  }
}

void conectarWiFiInicial() {
  WiFi.mode(WIFI_STA);
  WiFi.setAutoReconnect(true);
  WiFi.persistent(false);

  Serial.printf("[WIFI] Conectando a la red '%s'", WIFI_SSID);
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);

  unsigned long inicio = millis();
  while (WiFi.status() != WL_CONNECTED && (millis() - inicio < 20000UL)) {
    delay(500);
    Serial.print(".");
  }

  if (WiFi.status() == WL_CONNECTED) {
    primeraTelemetriaPendiente = true;
    alConectarWiFi();
  } else {
    Serial.println("\n[WIFI] No se logró conexión inicial en 20s; se "
                   "reintentará automáticamente en loop().");
    ultimoReintentoWifiMs = millis();
  }
}

// ============================================================================
// Setup & Loop principal
// ============================================================================
void setup() {
  Serial.begin(115200);
  delay(200);

  analogReadResolution(12);
  pinMode(PIN_HUMEDAD, INPUT);
  sensorTemperatura.begin();

  Serial.println("\n==================================================");
  Serial.println("  Telemetría IoT lotPlatano - DOIT ESP32 DEVKIT V1");
  Serial.printf("  Dispositivo: %s (%s)\n", DEVICE_NAME, DEVICE_ID);
  Serial.println("==================================================");

  conectarWiFiInicial();
}

void loop() {
  unsigned long ahora = millis();

  // Reconexión automática de Wi-Fi
  if (WiFi.status() != WL_CONNECTED) {
    if (wifiEstabaConectado) {
      Serial.println("[WIFI] Conexión perdida. Intentando reconectar...");
      wifiEstabaConectado = false;
    }
    if (ahora - ultimoReintentoWifiMs >= INTERVALO_REINTENTO_WIFI_MS) {
      ultimoReintentoWifiMs = ahora;
      WiFi.disconnect();
      WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
    }
    delay(100);
    return;
  }

  // Si acaba de reconectar Wi-Fi
  if (!wifiEstabaConectado) {
    if (!primeraTelemetriaPendiente && ultimaTelemetriaMs == 0) {
      primeraTelemetriaPendiente = true;
    }
    alConectarWiFi();
    ahora = millis();
  }

  // Renovación preventiva del idToken cada 50 minutos
  if (!firebaseIdToken.isEmpty() &&
      (ahora - ultimoTokenMs >= INTERVALO_RENOVACION_TOKEN_MS)) {
    renovarTokenFirebase();
    ahora = millis();
  }

  // Heartbeat cada 60 segundos
  if (ahora - ultimoHeartbeatMs >= INTERVALO_HEARTBEAT_MS) {
    enviarHeartbeat();
    ahora = millis();
  }

  // Primera lectura a los 5 segundos de conectar Wi-Fi
  if (primeraTelemetriaPendiente &&
      (ahora - momentoConexionWifiMs >= DELAY_PRIMERA_LECTURA_MS)) {
    primeraTelemetriaPendiente = false;
    ultimaTelemetriaMs = ahora;
    procesarYEnviarTelemetria();
    return;
  }

  // Telemetría periódica cada 5 minutos
  if (!primeraTelemetriaPendiente &&
      (ahora - ultimaTelemetriaMs >= INTERVALO_TELEMETRIA_MS)) {
    ultimaTelemetriaMs = ahora;
    procesarYEnviarTelemetria();
  }

  delay(50);
}
