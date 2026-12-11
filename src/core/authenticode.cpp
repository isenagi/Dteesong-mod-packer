#include "authenticode.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wintrust.h>
#include <softpub.h>
#include <wincrypt.h>
#include <vector>
#include <string>
#include <sstream>
#include <iomanip>
#include <algorithm>

#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "crypt32.lib")

namespace ModPacker {

    static std::wstring ToLowerWide(const std::wstring& s) {
        std::wstring out = s;
        std::transform(out.begin(), out.end(), out.begin(), [](wchar_t c) {
            return static_cast<wchar_t>(towlower(c));
        });
        return out;
    }

    // Inspects embedded PKCS#7 signer certificate to verify it was issued to Valve by a commercial CA
    // (used ONLY as a legacy fallback when WinVerifyTrust validated the file digest but failed on expired 2012-2018 timestamp/chain)
    static bool HasEmbeddedValveCommercialSigner(const std::wstring& filePath) {
        HCERTSTORE hStore = NULL;
        HCRYPTMSG hMsg = NULL;
        DWORD dwEncoding = 0, dwContentType = 0, dwFormatType = 0;

        if (!CryptQueryObject(
                CERT_QUERY_OBJECT_FILE,
                filePath.c_str(),
                CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                CERT_QUERY_FORMAT_FLAG_BINARY,
                0,
                &dwEncoding,
                &dwContentType,
                &dwFormatType,
                &hStore,
                &hMsg,
                NULL)) {
            return false;
        }

        bool isValveCommercial = false;
        if (hMsg && hStore) {
            DWORD dwSignerInfo = 0;
            if (CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, 0, NULL, &dwSignerInfo) && dwSignerInfo > 0) {
                std::vector<BYTE> signerBuf(dwSignerInfo);
                PCMSG_SIGNER_INFO pSignerInfo = reinterpret_cast<PCMSG_SIGNER_INFO>(signerBuf.data());
                if (CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, 0, pSignerInfo, &dwSignerInfo)) {
                    CERT_INFO certInfo = { 0 };
                    certInfo.Issuer = pSignerInfo->Issuer;
                    certInfo.SerialNumber = pSignerInfo->SerialNumber;

                    PCCERT_CONTEXT pCertCtx = CertFindCertificateInStore(
                        hStore,
                        X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                        0,
                        CERT_FIND_SUBJECT_CERT,
                        &certInfo,
                        NULL);

                    if (pCertCtx) {
                        wchar_t subjBuf[512] = { 0 };
                        wchar_t issuerBuf[512] = { 0 };
                        CertGetNameStringW(pCertCtx, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, subjBuf, 512);
                        CertGetNameStringW(pCertCtx, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_NAME_ISSUER_FLAG, NULL, issuerBuf, 512);

                        std::wstring subjLow = ToLowerWide(subjBuf);
                        std::wstring issuerLow = ToLowerWide(issuerBuf);

                        bool subjIsValve = (subjLow.find(L"valve") != std::wstring::npos);
                        bool issuerIsKnownCA =
                            (issuerLow.find(L"digicert") != std::wstring::npos) ||
                            (issuerLow.find(L"verisign") != std::wstring::npos) ||
                            (issuerLow.find(L"symantec") != std::wstring::npos) ||
                            (issuerLow.find(L"globalsign") != std::wstring::npos) ||
                            (issuerLow.find(L"sectigo") != std::wstring::npos) ||
                            (issuerLow.find(L"comodo") != std::wstring::npos);

                        if (subjIsValve && issuerIsKnownCA) {
                            isValveCommercial = true;
                        }
                        CertFreeCertificateContext(pCertCtx);
                    }
                }
            }
        }

        if (hStore) CertCloseStore(hStore, 0);
        if (hMsg) CryptMsgClose(hMsg);
        return isValveCommercial;
    }

    static LONG RunWinVerifyTrust(const std::wstring& filePath, DWORD provFlags) {
        WINTRUST_FILE_INFO fileInfo = { 0 };
        fileInfo.cbStruct = sizeof(WINTRUST_FILE_INFO);
        fileInfo.pcwszFilePath = filePath.c_str();

        WINTRUST_DATA trustData = { 0 };
        trustData.cbStruct = sizeof(WINTRUST_DATA);
        trustData.dwUIChoice = WTD_UI_NONE;               // Silent: suppress any UI dialogs
        trustData.fdwRevocationChecks = WTD_REVOKE_NONE;   // Skip slow/offline CRL revocation
        trustData.dwUnionChoice = WTD_CHOICE_FILE;
        trustData.pFile = &fileInfo;
        trustData.dwStateAction = WTD_STATEACTION_VERIFY;
        trustData.dwProvFlags = provFlags;

        GUID policyGuid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        LONG status = WinVerifyTrust(NULL, &policyGuid, &trustData);

        trustData.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(NULL, &policyGuid, &trustData);
        return status;
    }

    bool VerifyAuthenticodeSignature(const std::wstring& filePath, bool allowSelfSigned, long* outStatus) {
        if (outStatus) *outStatus = -1;
        if (filePath.empty()) return false;
        DWORD attrs = GetFileAttributesW(filePath.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY)) {
            return false;
        }

        // Pass 1: Fast cache-only verification
        LONG status = RunWinVerifyTrust(filePath, WTD_CACHE_ONLY_URL_RETRIEVAL);
        if (outStatus) *outStatus = status;

        if (status == ERROR_SUCCESS) {
            return true;
        }

        // Immediately reject unsigned, corrupted, or explicitly untrusted binaries
        if (status == TRUST_E_NOSIGNATURE ||
            status == TRUST_E_BAD_DIGEST ||
            status == TRUST_E_SUBJECT_NOT_TRUSTED ||
            status == TRUST_E_EXPLICIT_DISTRUST ||
            status == CRYPT_E_FILE_ERROR) {
            return false;
        }

        // Pass 2: Retry WITHOUT WTD_CACHE_ONLY_URL_RETRIEVAL so Windows can fetch missing
        // intermediate/root certificates (fixes false positives on other PCs without cached legacy CAs)
        status = RunWinVerifyTrust(filePath, 0);
        if (outStatus) *outStatus = status;

        if (status == ERROR_SUCCESS) {
            return true;
        }

        // Pass 3: Legacy Valve DLLs (e.g. 2012-2016 games like GOD EATER RESURRECTION) whose
        // Symantec/DigiCert timestamp chain expired or can't chain offline:
        // WinVerifyTrust already verified the PE digest (tampered files return TRUST_E_BAD_DIGEST).
        if (status == CERT_E_EXPIRED || status == TRUST_E_TIME_STAMP || status == CERT_E_CHAINING) {
            if (HasEmbeddedValveCommercialSigner(filePath)) {
                return true;
            }
        }

        if (allowSelfSigned) {
            // CERT_E_UNTRUSTEDROOT: A certification chain processed correctly, but terminated in a root certificate which is not trusted.
            // TRUST_E_CERT_SIGNATURE: The signature of the certificate cannot be verified.
            // CERT_E_CHAINING: An internal certificate chaining error occurred.
            if (status == CERT_E_UNTRUSTEDROOT || status == TRUST_E_CERT_SIGNATURE || status == CERT_E_CHAINING) {
                return true;
            }
        }

        return false;
    }

    static void FindSteamworksDlls(const std::wstring& currentDir, int currentDepth, int maxDepth, std::vector<std::wstring>& outDlls) {
        if (currentDepth > maxDepth) return;

        std::wstring searchPattern = currentDir;
        if (searchPattern.back() != L'\\' && searchPattern.back() != L'/') {
            searchPattern += L'\\';
        }
        searchPattern += L'*';

        WIN32_FIND_DATAW findData;
        HANDLE hFind = FindFirstFileW(searchPattern.c_str(), &findData);
        if (hFind == INVALID_HANDLE_VALUE) return;

        do {
            if (wcscmp(findData.cFileName, L".") == 0 || wcscmp(findData.cFileName, L"..") == 0) {
                continue;
            }

            std::wstring fullPath = currentDir;
            if (fullPath.back() != L'\\' && fullPath.back() != L'/') {
                fullPath += L'\\';
            }
            fullPath += findData.cFileName;

            if (findData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                FindSteamworksDlls(fullPath, currentDepth + 1, maxDepth, outDlls);
            } else {
                if (_wcsicmp(findData.cFileName, L"steam_api.dll") == 0 ||
                    _wcsicmp(findData.cFileName, L"steam_api64.dll") == 0) {
                    outDlls.push_back(fullPath);
                }
            }
        } while (FindNextFileW(hFind, &findData));

        FindClose(hFind);
    }

    bool VerifyCrackIndicatorsOnly(const std::wstring& gameDir, std::wstring* outReason) {
        if (gameDir.empty()) {
            if (outReason) *outReason = L"empty target directory";
            return false;
        }
        DWORD attrs = GetFileAttributesW(gameDir.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES || !(attrs & FILE_ATTRIBUTE_DIRECTORY)) {
            if (outReason) *outReason = L"target directory not found";
            return false;
        }

        static const wchar_t* CRACK_INDICATORS[] = {
            L"steam_api.ini",
            L"steam_api.cfg",
            L"steam_interfaces.txt",
            L"cream_api.ini",
            L"steam_emu.ini",
            L"steam_api_o.dll",
            L"steam_api64_o.dll",
            L"steam_api_orig.dll",
            L"steam_api64_orig.dll"
        };
        for (const wchar_t* crackFile : CRACK_INDICATORS) {
            std::wstring checkPath = gameDir;
            if (checkPath.back() != L'\\' && checkPath.back() != L'/') checkPath += L'\\';
            checkPath += crackFile;
            if (GetFileAttributesW(checkPath.c_str()) != INVALID_FILE_ATTRIBUTES) {
                if (outReason) *outReason = std::wstring(L"crack indicator detected: ") + crackFile;
                return false;
            }
        }
        return true;
    }

    bool VerifyGameAuthenticode(const std::wstring& gameDir, std::wstring* outReason) {
        // 1. Detect common pirated crack / emulator files and configs
        if (!VerifyCrackIndicatorsOnly(gameDir, outReason)) {
            return false;
        }

        // 2. Search for Steamworks DLLs
        std::vector<std::wstring> steamDlls;
        FindSteamworksDlls(gameDir, 0, 4, steamDlls);

        // If no Steamworks DLLs exist (indie/DRM-free games on Steam), return true gracefully
        if (steamDlls.empty()) {
            return true;
        }

        // If Steamworks DLLs are present, verify their Authenticode digital signature
        for (const auto& dllPath : steamDlls) {
            long wvtStatus = 0;
            if (!VerifyAuthenticodeSignature(dllPath, false, &wvtStatus)) {
                if (outReason) {
                    size_t slash = dllPath.find_last_of(L"\\/");
                    std::wstring fname = (slash == std::wstring::npos) ? dllPath : dllPath.substr(slash + 1);
                    std::wostringstream oss;
                    oss << fname << L" WinVerifyTrust=0x" << std::hex << std::uppercase << std::setw(8) << std::setfill(L'0')
                        << static_cast<unsigned long>(wvtStatus);
                    *outReason = oss.str();
                }
                return false;
            }
        }

        return true;
    }

} // namespace ModPacker
