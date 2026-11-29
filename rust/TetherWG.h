// The C API of Tether's WireGuard server, the Rust core (rust/src/lib.rs). The same functions and
// types as the header cgo writes for the Go server (WireGuard/exports.go upstream), so
// WireGuardServer.swift builds against either. Strings returned are freed with TetherWGFree.
#include <stdint.h>

void TetherWGUseExtensionLimits(void);
int TetherWGBoostThreads(void);
void TetherWGSetCellularOnly(int on);
char* TetherWGStart(char* host, int port, uint8_t* privateKey);
void TetherWGStop(void);
char* TetherWGSetPeers(uint8_t* keys, char* addresses, int count);
void TetherWGFreeMemory(void);
char* TetherWGStats(void);
char* TetherWGDiagnostics(void);
void TetherWGSetInfo(char* info);
// Rust core only: GET http://10.7.0.1/speedtest?streams=N runs handler(N) on the server's thread;
// the run's result (a JSON object) comes back through TetherWGSpeedTestDone.
void TetherWGSetSpeedTestHandler(void (*handler)(int streams));
void TetherWGSpeedTestDone(char* result);
void TetherWGFree(char* p);
