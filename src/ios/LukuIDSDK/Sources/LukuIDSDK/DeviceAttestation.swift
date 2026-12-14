// SPDX-License-Identifier: Apache-2.0
import Foundation
import CryptoKit
import Security

struct DeviceAttestationInputs {
    let id: String
    let key: String
    let attestationSig: String
    let ctr: UInt64?
    let vendor: String?
    let recordID: String?
    let certificateChain: String?
    let created: Int64?
    let attestationAlg: String?
    let attestationPayloadVersion: Int64?
    let trustProfile: String

    init(id: String,
         key: String,
         attestationSig: String,
         ctr: UInt64? = nil,
         vendor: String? = nil,
         recordID: String? = nil,
         certificateChain: String?,
         created: Int64?,
         attestationAlg: String?,
         attestationPayloadVersion: Int64?,
         trustProfile: String = ProcessInfo.processInfo.environment["LUKUID_TRUST_PROFILE"] ?? "prod") {
        self.id = id
        self.key = key
        self.attestationSig = attestationSig
        self.ctr = ctr
        self.vendor = vendor
        self.recordID = recordID
        self.certificateChain = certificateChain
        self.created = created
        self.attestationAlg = attestationAlg
        self.attestationPayloadVersion = attestationPayloadVersion
        self.trustProfile = trustProfile
    }
}

func buildRecordAttestationPayload(id: String, key: String, ctr: UInt64? = nil, vendor: String? = nil, recordID: String? = nil) -> String {
    if let ctr, let vendor, let recordID, !recordID.isEmpty {
        return "attestation:\(id):\(key):\(ctr):\(vendor):\(recordID)"
    }
    return "\(id):\(key)"
}

func buildRecordHeartbeatPayload(id: String, lastSyncUtc: Int64, ctr: UInt64? = nil, recordID: String? = nil) -> String {
    if let ctr, let recordID, !recordID.isEmpty {
        return "heartbeat:\(id):\(lastSyncUtc):\(ctr):\(recordID)"
    }
    return "heartbeat:\(id):\(lastSyncUtc)"
}

struct ExternalIdentityInputs {
    let endorserID: String
    let rootFingerprint: String
    let certChainDer: [String]
    let signature: String
    let expectedPayload: String
    let trustedFingerprints: [String]
}

struct CertificateChainValidationResult {
    let ok: Bool
    let reason: String?
    let certificates: [SecCertificate]
}

private let dacValidityAnchorGraceSeconds: Int64 = 3600

enum CertificateValidityAnchor {
    case created
    case dacNotBeforePlusGrace
}

// Trusted Root Certificates (PEM)
private let TRUSTED_ROOT_CERTS_PEM = [
    """
    -----BEGIN CERTIFICATE-----
    MIIVwTCCCL6gAwIBAgIUfooekdqQRLonTDsAm1pbSkPdQMMwCwYJYIZIAWUDBAMS
    MDsxCzAJBgNVBAYTAkVVMQ8wDQYDVQQKDAZMdWt1SUQxGzAZBgNVBAMMEkx1a3VJ
    RCBQUUMgUm9vdCBDQTAgFw0yNjA0MDExMTEwMjJaGA8yMDU2MDMyNDExMTAyMlow
    OzELMAkGA1UEBhMCRVUxDzANBgNVBAoMBkx1a3VJRDEbMBkGA1UEAwwSTHVrdUlE
    IFBRQyBSb290IENBMIIHsjALBglghkgBZQMEAxIDggehAPqY2UKfg+Gwft+MLz8K
    CQb2Khq9pBNWi40DkSQ48AMr5e7U7OF4SHv1f51n0GxfECb7Rx7OSHaQJwuQL5Ro
    aSp3/63gvm+YiHKeXwQcvSecYJIXqlvqfxHQvXyeoQtB4FEOS9fSGdixv1FrrobN
    h+XqbZ/i2UBdoekQOM9bLSCbKJzpgNxzGCENRPlssBPpHeqxxOKAmy3zN1avoCzZ
    tQt9sKLK/o43YLxwwCVtJSueRr6K2DTTyq/wfqiodGl2OTYSI3oShLkgBKUpQY63
    iPJR9AIm7R6Zz+OQLzLwBVpe576vmjU6PmPvhP14V7wRvu7iBD2O438B+BCA2I8x
    QY7ezqPF43cSNnIBxOAHlH2qDgVx2hjjKl/Z/VG/mViNuP/8J2pMEa+EktFXsJx8
    PK5gehYfJIGp5sMO0KKu90EC7Gk1cfWTp1Aj5Cttb1TrWRiEN3G0QFjGdaqWyJKR
    7Mw5RiYL9J8dNOiN2VTD1nepRx2bAhNopEa5KOXV+xo7Z0C2CcAL8K0PNgttFmMk
    2rk6pzruxl11AmUC13txcQnI3v0lF1N+6TrAZJwCc0Cg7Nv4yi+V6V9OP2+oqCcw
    Xd00aGbY3LxFkyDRC72NpbhShMSyaPaiodbk/R/JyefmDVCXXI0OhY8X3Uk2TFXS
    KzXra34uc1578cymGc9RsqRGoq1dhE51UUK1DBEeY2pNvXPZdFs4f+XpSgWMaLZw
    6myazHpkX3z7u4ooXBnCcNyTQDpG5WnNr3BVoV58yaaTMmvQV6h5qepb+TNpm7Gc
    AIS2UlB8qq+8/p9qRxgriiSBuiP7rth0LHv1Nb7hx6op3j11rYQZ2T+fUj9VWDK4
    41H41wlwtp2xDV1DJnvcba0DgjAbw7MTjACnTYDKpM5rFNABLgIXYQT48OKqV2L9
    uXnc5mXmWgIhDqDhdSt5qex8N+/jU6pXt7nMA5k0Fu0rG1pSNHYuuWdJ2Tvz2bqb
    /HYF15JZ7Xelev66UPaVe3/tz5OVWoXvf1XVPMSv3e9wePkainNeNoQ8aACGJhjM
    AHVw1diISewDY916kKSMPpKiM7tHT3vFIPW0k6GGXoa85S/NIRtJE5o3x8ObGKDU
    khJO4Kxqo1/w6LnypsvMlCIJsm+8YWjJzWkUlUokbfu4ZrJPRrhXZOYAMmh2hu44
    P53bekSz68Unc1fTOPPkemjIp2jggjz9xD9A6WZrSAxorpjICh4pnWObWVP6dx6u
    JEVRMe2d6IdhOa70muhqv/smZabYUE8i/7nQ32Tser9Rg6sW9xRCWeTtRpP2g6gN
    2H1CU2LCfjatDLP3VN+kVF63dzxr/s8BxMUXcAlr57U+rB9FcHGpPXHTN+Z8qwRV
    W06TW14Jk+rjlrAW0i5x9CxyP1pzh8EL/u3ysOUJ/jrK3vuK9h2vMyu5/cAPhWGa
    jC4CVUB67t+hufpcPc++9rioG0UcPa+YE4EzTUKVhQO6DocAUcds7IZXcOP2/Zj4
    yDQUOS8ATmSmoCbAAF+e1C4SVepuBUN1aCYaaFY3+yitEG67//DqvBiQOqu+f2xr
    fBSNjfRglWmZy02AHmvY+fvb7HSFRMrVETRC6UCRqXHfzqz6poOigMAMXXM/7RJG
    8sOmN40JvqYTwA8FnA/gPIRYZT8mXaGMndwP1Bhk4/MyH/jd4drIy8nUaWddfxH0
    p14ld4zWyJQnUPDa5yQIBFZSegdI5p/kyOb74NgZQiRJSRK2hS821/O8qtdvCx/e
    KPuXmyuordbCXVHIlZ2SaBIw/IlDyjNMvaejc5AfSL4XetQiFnO642nSn81T1NKT
    nR2dsnQ2t3viNG86tfp0T35G2CQnPD+iEnyDRA817okjaa77idSBTPa3KF64vEK0
    7D7NSYGTbBYEDxdTMSNVoup3n/AZfOvEsR5dKWwZvgbXmEMCAomcYLz8+Se/qn0L
    rlOwbmKFKmTWMKAjMdv8sI+vlCW8XRYt0xVrGiQ35lljVm4lPuBM5+XIG97R9xNj
    jdt1U8K8wW4OB8mg5r6rG1JJGAXBiKbwNWiddVS34tpjwpelKoov/vHacLj2gP53
    kFOGBGnLaq1ACAqv9yn7UCdJ0h4nYPsd3Eevwz+ZI/2rVSrxnIPsCASheCeGtcMg
    5LpewgavMOIZFSWEGnswblrLyPJD1kK5thT7TJiwqYA+PCJ+h6rJ0BTe8UiZOtvy
    gLjvqTmjo+iypD6GZdMXKzLENI7UihmAfH9RavJXqcpIDm8vsfDMhm5TOJ+3hXhU
    0a1jwNZKxKbULwcY77dpcNA07T+xWXxbJOmu0SMl7U5MO9+zNO5A/5qVO4j5lfz2
    Qe6dXYJxc3jlWcfPKlw4PNCRFVR3CifduPZVcoglX0T5u9oO0NKXK2CtYlCEuGNA
    pjOnCIPI2cMpiUf5lEH1QMVO/l9xZlT+su+vquoCUvMOv1VPze3fOPWUqM4NZLGH
    An3vcUK1EKUcEwSS42kowvCKId1QL1QXdoUffG5K3zt+IfDMzYc6JufdUo+X3Bd5
    KUlj1lc7dh8MKDK/jWjrxj8V7zZAq7Tc7/jde/fmKfMWFmxWG9U3nBjYb85AcSE5
    vWn2BK/zwI8eimSdNLsY4o5Zo0IwQDAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB
    /wQEAwIBBjAdBgNVHQ4EFgQUcW3eH6pWJcD+uoLcPr0TuOYQjXcwCwYJYIZIAWUD
    BAMSA4IM7gAoefUnUDQbu8jhreiaeXW4B5nHFq4W0AKz8Tw8CceQxPwrOWwZ16nv
    FJYwkMQ4QRU6BjTpAt9b1nZL0JGgbliW1NgJ25/loqlpWJsdGzzYBleKUiOpQvAE
    iZaPk61niYug4g3X10iZ935XpvmraYXuRIOraMXaP1gJIbLy1EAAzRm6LEF5JBPZ
    zIEbUg2mo1Q3Cm/rSWj4GnAdZ6MwqWoivbuoSBPTmx40uIY4dIm47AqNyl6BFEAD
    gwbbI7wuSHWH9+LwdQ5+4SL38zK526fGpWB6NYyfRMLf7TjXvm+p5zcStsvN+SOY
    +5xEFwN/EhMPnaqqIkPGNMnIPrdTJ9m0BtNuknSN2daiyLG2OQ7jg+V+ILYQPKXn
    9qm+3QH61FgLQnVkxH2ep1RC2h5Z2ROIBCeaLtuQDZUQSYeHKSinIJVKhLQuIhPx
    Re9JDfIqquHVuJPElqC5zEC68hWocrTEiIRD/BwfklvO4XSYmD05Mo8ULZYaH7/a
    oEpFWCsuzBH7v5Pu2iHHC5OCMs8WcOh2GvnegzMTz0AWCLHg1/g9YOuTk7loGs9e
    +vOL1LCdImabTcgEC4MIPZhP6u2puBEerh4X8iDP5NKEdudlyrKeKNAW2P9qfJie
    nRgsBoICVlxnsM2rzBRnFCr5wJnJvt45HzG1jXqFL8taEe1IlwyzZEKzOOpmu4aJ
    t7quFHcfH2gimwN0tUt1x7LFZ7WMAnRZVw8aadVxVEcht4qYFDWDZIoTpeZ5TniB
    y106Jb+e1Rgb9e3e9JxqZUZlSABWJPN/ACDBEWxynGg2XxdD4YwMZwkZgresmGga
    unNg6lZkLIrfn541wfS8HbIeG2MGCGeFlFytFHIH94HoSQ38RktY7Q+1mO9qSeSv
    WDqpsVfHzBDCAtoM+M9X1etYcJOIXt+pMjn7J2Cngv3+BmPYpSRbhPT08VoJYmhU
    YL1HW0RfPiLdVmzseIaL54i2agAbjZH96y1ssL/7iFptZIPdntm1On/mV18til8m
    JfYtKRUv4lBU/8Cmc93c5d25jMmd2NoRTPw7h8ngoXtcujNbA1v8SuEwMSQUVj9U
    OtNT2Fwng32kbrfyPnW8Xp8SknCM28JV0MjjkR0w6n1Csz7qf6skSbeVz75dJbyA
    rMHAZz/Jf8jVekbFfUlpzOqPK8psK2YeTdzeSPM2Q+KXzJh0Gq3c2U3Masdx7G0E
    o3V7gTD508r3Iw1dzezpPRNNPwMptiA6VkKXMgndNTKoC1HYOj39wiKnGQMlIYfu
    exn8qstwXepbAS5wgMCvneyX8yumIxjrZI9j1bEx0bP6Y/u6RwJSMVPJiuLrme99
    7UjR4Soi2O6JnQz7T1wRdTxLYUlg04TgckvJIEWKnGRxbxGpYmRtKK0UZ7Kpyu9h
    hxgzm3GWzltU886QXukGdjdB9RRBOTJ5VAMfj5E7ZaeyhIH+zcDtC0v57JW70KUX
    DaUfpqDWr0CyIbTOLsGBDL9U7LgKve93cH69ugPlTfTcwhGcgd/QbcKYnpfBII1L
    KDE6v3rbSFoVyw3z31RRp2RaGrFy6NzA2HHTcXU4cPif/xfGEFsVDHHCsPT49q8D
    c+hRu8SF7tde4kTBJJLezN1mdDBdnJjjTtd7wEsDRN6I+slSpyVHTqvOHvp9lff4
    +JXLljMbH/BdOdJTd9EmpjQd5rHcJ9Wb6FQy2BQX5nOYXL+q1RGfLbGdpUcy3f+l
    VOwH0e4ES7ovMlRLwfWWbSAmw5WR4qmoqEEOjQ0p3URU7j5L9rszsEJkydMRm6qi
    sLtF0V1yX7Jr1SqhUh2I6O9g3+PcqRyb3p6a/ptr4CAytDKWAMTk+YRYL2WGJlmH
    ExL3JbWFyaVKNg+H5B/peC59U9P1ixRoMSSAvhWTdgIpMKbwPiXU7V2SFi3H4K2F
    Ni/PmLlmqJ5NnPwiM6wjkoTqIPiwgCpC+e0VLiwaY1YKI//sgK6TDX7ZxhN1gCGi
    qunxYC9OIdS/wZgYyMg7NRir3IAAZCskMTTt7E3AIt9KLjwoIVB/I3YuDRW+JZPg
    aXR4ws6SYk8ac25kw2nptyCRP9m9xCYVl+hmA52udqLPcVszXNU8TJUK+TGG+02M
    rbBiHhBQ2xWCriHDcLrxh78nC8mMrL/jPg6RCAFZW+OVjfScT5SobBa4gX24nuZT
    RjNpz38WyrBXbsbiTt3+QeEw9wBYSvZtJMO2Hn8EsWO3hjAbHAAFPceNZx/E08rX
    4Qbn8zJFhx3O0wj8NolFdZ5vN5mUYoCQnSYKJ2nT5E2bkX+jcyOTC3o8hEzZH5K+
    RhK2l5fUCZOyZcMbRlVl6Fu7WUoWTrsOmAp2+h1Tw/xBS6bOTKO+WdUC/S3IPApx
    +lmGDbpzhLpgXViwsndmhsbf/1NFXWKkq6t7qjNtaWvMsi3fkESUS5aqAzr5OMOg
    O7yCErs0/HDmz6Tq2QYFGpBg0ixgjPPc/IDfFaO9F0IesjGWX/CC58L1CoWKhr3+
    daMjPtOlihwM0hAKYA64C9dB6NXBCVKJu3Gg0UyqLVxGzRHevzJcn+SNtFTs6fKW
    mZMrR+O99CmFYapCFFPgekYkaOuj5IoHQVqXz2RipmZBYnCCPpAqpIE4DPTJ+f18
    D5e8f2gD1/2mwj0kv11y6ao2xDoU2ip8WD8pePwMqF8E82UFdFImOVHAAew+eB2C
    yhCBMgmILKjRA8RDsSgfTG8wNlN1FGqA4sjhq0uaP3eD9Gt/Ny+hKu+uRsrK1XOB
    3ypPGXfgwv15nmj7XHnd5SORv9vJZrONwXQLTOSKj8au/R6b1zxOwarDrCVNv0mK
    W+RXM/77HKqV97xLIGiCMdU71ZEhHjWFYEh87koSHQFOV+hPTv2uAtySJt/su5dL
    oZMdzArGz4W3jlYEXFkBJa338c9PkPCFou1UuZ4UwE+yrFxxXkttfmpByKWOLkl+
    gapypRbcYkmD+MzGG4i1qILI/+7xs2Td3zjD8blSuws1SHdA8rLojCbaOQID5Jjo
    pT6HCq219KItp9u5DkT4NJLxDJm/fXgrFkN4Xn1iX6t4VG4ox4sawfDNiZbBI+uf
    Vi/x16yLlPgP6SqcS+GZfwDlWeclwIUAF8ALMTJsL6vDJYTobie001uIDYdNZjfp
    Sd9gQrF7Dv7Lm7KK4gtNAj1fkr4o5bu4Ii/jQywEY6XHS77unxlwXOl7SFEHw1q4
    rvZhUUlaOYOCQD5jWzozJy/ZcHoZjc4A2wbvEVo/GbvovmFfdBOtN1x7WPSJ8M/e
    shKZLMMWrIB0OzbyFvZ3ZtXFnJUq5eCHSV14g5KD2gTBCRBV2ztrOQ3K6UDtEHhO
    cO8JInmvFcYeIV3tg3IvolxqvBoGrvDoDGNnQ8ALnBls62vDgeOddot/rLxL8yNS
    MG05z9wBan4rOCwSVmADxOzdd9X08JTsrv+myBluc0rZ36rApvaxEDC8woohZXEi
    /jx5CxLm1WIjnH6YQHZaD/e2947Q0FglcIg2LOWDJhfcnt+2/+L5ne3Bs9XMNwKC
    ZFr68MQXHC9j1Fgf4HZcp3kfakeWt2YiSCTPjQNwlt+9oD1lNQnEA8wX8z39Uuh2
    SwWN/Rn1cLZi2t/wMoTPiTi75jhOYVp3zsST4iTtoka0sOyVjBrCi4/eArPa/UTE
    NwUQHvnIx/BRzNDkT0fw5GwcB3F4XfRkE4xDoUozFaltZEBSTDa8lI9BoTiCgcmP
    atrqRkMhZIqaIst3TZTFOTQNUcLSF3smGANOFYENsU5jGoDB7D85DdiDnWqkYs94
    oQCGIzyfjz1Z8kY6kOopAw80ZSn1bEkMLDpjiYwoKihzc8IY7cqVKJWRC9qJQYpR
    cCB2e8TMS3f689TqoLsMKKEGe1jFX0M16iwXRJq9Oviz4AtT7hB18vJCy8RyHaIt
    R0Z60uwdoDxnrqbKYxQaDvM+5C53uIST61isl9MEIVNaRHiDj3iQ2u1005h283ZX
    4sric2DSqRx+AaogeXsZIZxaOJdiAhfx6DwQzXJ5DL4ObFfoSPjJ/CbHUXImU1yF
    kl2h0SlPEKBPAhm9/PUN3wPVB1QehPnMeK7mnIFsguAzP34cOXwqPH+u/pCErlKp
    FWHU5R3oSudVivNcPk7c9qrhOZDIzXsha5t0wWWESiBWGu5guL73z1psilk3nld8
    EROMUkI09paLBpLBWKd0rJFpKhJWHqQHVYSH+Iv6Wc3F486rC51n/5q3ryJpvcu/
    haYPGBrQyH4iiaC6OjOVP4H7JJ8jxWYS7Aa64ldqsygDXAQqznXdBIMHDRu5m+gY
    ETdmmR0d7WfDe8lq/zPdEt8TbhjwmhKUDkjZlslFx61LJU1stQTcIzdXWn6MtNvh
    7PQXQH7U2Gdqv97vWNl1zd8AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAK
    DxQWGRk=
    -----END CERTIFICATE-----
    """
]

/// The hard-pinned LukuID offline root(s).
let pinnedRootCertificates: [SecCertificate] = TRUSTED_ROOT_CERTS_PEM.flatMap { parsePEMChain($0) }

private func trustFailure(_ id: String, _ reason: String) -> Result<Void, DeviceTrustError> {
    .failure(DeviceTrustError(id: id, reason: reason, attemptedKeyIds: []))
}

/// Verifies a device `info` attestation: the device signature over "{device_id}:{public_key}:{alg}" when
/// the device reported its alg (`attestationAlg`, exact registry name), otherwise the legacy
/// "{device_id}:{public_key}" accepted only for an ML-DSA-65 DAC key (or the record binding payload),
/// with the device key's registry algorithm (`attestationAlg`; nil or empty: the DAC leaf key's algorithm), a valid registry-algorithm DAC chain to the pinned root,
/// and a DAC leaf whose key is the device key of that same algorithm. There is no fallback to any
/// other key or algorithm.
func verifyDeviceAttestation(
    _ inputs: DeviceAttestationInputs,
    revocationManager: RevocationManager? = nil,
    trustedRoots: [SecCertificate] = pinnedRootCertificates
) -> Result<Void, DeviceTrustError> {
    if inputs.attestationSig.isEmpty {
        return trustFailure(inputs.id, "attestationSig missing")
    }
    guard let signatureData = SignatureAlgorithms.decodeBase64Strict(inputs.attestationSig) else {
        return trustFailure(inputs.id, "attestationSig is not valid base64")
    }
    var declared: SignatureAlgorithm?
    if let algorithm = inputs.attestationAlg, !algorithm.isEmpty {
        guard let entry = SignatureAlgorithms.named(algorithm) else {
            return trustFailure(inputs.id, "RECORD_ALG_UNSUPPORTED: Unsupported attestation algorithm \(algorithm); only \(SignatureAlgorithms.namesDescription) are accepted")
        }
        declared = entry
    }
    if let declared {
        guard signatureData.count == declared.signatureBytes else {
            return trustFailure(inputs.id, "attestationSig is not a \(declared.signatureBytes)-byte \(declared.name) signature")
        }
    } else if !SignatureAlgorithms.all.contains(where: { $0.signatureBytes == signatureData.count }) {
        return trustFailure(inputs.id, "attestationSig is not a signature of a registry algorithm")
    }
    guard SignatureAlgorithms.isRegistryPublicKey(inputs.key, alg: declared) else {
        return trustFailure(inputs.id, declared.map { "Device public key is not a \($0.publicKeyBytes)-byte \($0.name) key" } ?? "Device public key is not a key of a registry algorithm")
    }
    guard let chainPEM = inputs.certificateChain, !chainPEM.isEmpty else {
        return trustFailure(inputs.id, "DAC certificate chain missing")
    }

    let chainResult = validateCertificateChain(
        chainPEM,
        created: nil,
        trustProfile: inputs.trustProfile,
        revocationManager: revocationManager,
        validityAnchor: .dacNotBeforePlusGrace,
        trustedRoots: trustedRoots
    )
    guard chainResult.ok, let leaf = chainResult.certificates.first, let leafCertificate = registryCertificate(leaf) else {
        return trustFailure(inputs.id, chainResult.reason ?? "Invalid certificate chain")
    }
    let alg = declared ?? leafCertificate.keyAlgorithm
    guard leafCertificate.keyAlgorithm == alg else {
        return trustFailure(inputs.id, "RECORD_ALG_UNSUPPORTED: DAC leaf key is \(leafCertificate.keyAlgorithm.name), not the declared device algorithm \(alg.name)")
    }
    guard let devicePublicKey = alg.decodePublicKey(inputs.key), signatureData.count == alg.signatureBytes else {
        return trustFailure(inputs.id, "Device key or attestationSig is not of the DAC leaf algorithm \(alg.name)")
    }
    guard leafCertificate.publicKey == devicePublicKey else {
        return trustFailure(inputs.id, "DAC leaf public key does not match the device public key")
    }
    if let vendor = inputs.vendor, !certificateSubjectValues(leaf).contains(vendor) {
        return trustFailure(inputs.id, "Certificate does not contain expected vendor \(vendor)")
    }

    let hasModernAttestationBinding = inputs.ctr != nil && !(inputs.vendor ?? "").isEmpty && !(inputs.recordID ?? "").isEmpty
    let payloadString: String
    if hasModernAttestationBinding {
        payloadString = buildRecordAttestationPayload(id: inputs.id, key: inputs.key, ctr: inputs.ctr, vendor: inputs.vendor, recordID: inputs.recordID)
    } else if declared != nil {
        // Algorithm Binding: a device that reports its alg signs "{device_id}:{public_key}:{alg}".
        payloadString = "\(inputs.id):\(inputs.key):\(alg.name)"
    } else {
        // Firmware that reports no alg signs the legacy "{device_id}:{public_key}", which is valid only
        // for ML-DSA-65 keys. The form is chosen from the report alone; both are never tried.
        guard alg.name == SignatureAlgorithms.legacyUnboundAlgorithmName else {
            return trustFailure(inputs.id, "RECORD_ALG_UNSUPPORTED: a device that does not report its alg signs the legacy info proof, valid only for \(SignatureAlgorithms.legacyUnboundAlgorithmName)")
        }
        payloadString = "\(inputs.id):\(inputs.key)"
    }
    if alg.verify(publicKey: devicePublicKey, signature: signatureData, message: Data(payloadString.utf8)) {
        return .success(())
    }
    return trustFailure(inputs.id, "Attestation verification failed")
}

/// dotluku "Identity Binding Suffix", DAC side: a valid registry-algorithm DAC chain (evaluated at
/// the DAC anchor), a DAC leaf whose key algorithm is the record `alg` ([alg]; nil: the leaf's own,
/// used when the record alg is not in the registry and is already rejected) and whose public key
/// equals the record public_key, and a DAC serial equal to the bound identity.dac_serial. Replaces
/// the removed detached dac_signature. A reason starting `RECORD_ALG_UNSUPPORTED:` is an algorithm
/// mismatch.
func verifyDACBinding(
    publicKeyBase64: String,
    alg: String? = nil,
    dacSerial: String?,
    certificateChain: String,
    vendor: String?,
    trustProfile: String,
    revocationManager: RevocationManager? = nil,
    trustedRoots: [SecCertificate] = pinnedRootCertificates
) -> Result<Void, DeviceTrustError> {
    let id = ""
    let declared = SignatureAlgorithms.named(alg)
    guard SignatureAlgorithms.isRegistryPublicKey(publicKeyBase64, alg: declared) else {
        return trustFailure(id, declared.map { "record public_key is not a \($0.publicKeyBytes)-byte \($0.name) key" } ?? "record public_key is not a key of a registry algorithm")
    }
    guard let dacSerial, !dacSerial.isEmpty else {
        return trustFailure(id, "record does not bind a DAC serial (identity.dac_serial)")
    }
    let chainResult = validateCertificateChain(
        certificateChain, created: nil, trustProfile: trustProfile, revocationManager: revocationManager,
        validityAnchor: .dacNotBeforePlusGrace, trustedRoots: trustedRoots
    )
    guard chainResult.ok, let leaf = chainResult.certificates.first else {
        return trustFailure(id, chainResult.reason ?? "Invalid certificate chain")
    }
    if let failure = leafAlgorithmMismatch(leaf, declared: declared, role: "DAC") {
        return trustFailure(id, failure)
    }
    guard publicKeyMatchesCertificateLeaf(leaf, publicKeyBase64: publicKeyBase64) else {
        return trustFailure(id, "DAC leaf public key does not match the record public_key")
    }
    guard certificateSerialHex(leaf) == dacSerial else {
        return trustFailure(id, "DAC serial does not match the bound identity.dac_serial")
    }
    if let vendor, !certificateSubjectValues(leaf).contains(vendor) {
        return trustFailure(id, "Certificate does not contain expected vendor \(vendor)")
    }
    return .success(())
}

/// dotluku "Identity Binding Suffix", heartbeat side: a valid registry-algorithm SLAC chain, a SLAC
/// leaf whose key algorithm is the record `alg` ([alg], as for the DAC) and whose public key equals
/// the record public_key, and a SLAC serial equal to identity.slac_serial. [created] is the record
/// time for the chain validity window (nil skips it).
func verifySLACBinding(
    publicKeyBase64: String,
    alg: String? = nil,
    slacSerial: String?,
    certificateChain: String,
    created: Int64?,
    trustProfile: String,
    revocationManager: RevocationManager? = nil,
    trustedRoots: [SecCertificate] = pinnedRootCertificates
) -> Result<Void, DeviceTrustError> {
    let id = ""
    let declared = SignatureAlgorithms.named(alg)
    guard SignatureAlgorithms.isRegistryPublicKey(publicKeyBase64, alg: declared) else {
        return trustFailure(id, declared.map { "record public_key is not a \($0.publicKeyBytes)-byte \($0.name) key" } ?? "record public_key is not a key of a registry algorithm")
    }
    guard let slacSerial, !slacSerial.isEmpty else {
        return trustFailure(id, "record does not bind a SLAC serial (identity.slac_serial)")
    }
    let chainResult = validateCertificateChain(
        certificateChain, created: created, trustProfile: trustProfile, revocationManager: revocationManager,
        validityAnchor: .created, trustedRoots: trustedRoots
    )
    guard chainResult.ok, let leaf = chainResult.certificates.first else {
        return trustFailure(id, chainResult.reason ?? "Invalid certificate chain")
    }
    if let failure = leafAlgorithmMismatch(leaf, declared: declared, role: "SLAC") {
        return trustFailure(id, failure)
    }
    guard publicKeyMatchesCertificateLeaf(leaf, publicKeyBase64: publicKeyBase64) else {
        return trustFailure(id, "SLAC leaf public key does not match the record public_key")
    }
    guard certificateSerialHex(leaf) == slacSerial else {
        return trustFailure(id, "SLAC serial does not match the bound identity.slac_serial")
    }
    return .success(())
}

/// Lowercase hex of the DER serialNumber INTEGER content octets, including any leading 00.
func certificateSerialHex(_ certificate: SecCertificate) -> String? {
    guard let data = SecCertificateCopyData(certificate) as Data?,
          let algorithms = try? ASN1Parser.extractCertificateAlgorithms(data) else { return nil }
    return algorithms.serialNumber.map { String(format: "%02x", $0) }.joined()
}

/// `RECORD_ALG_UNSUPPORTED: ...` when the leaf key algorithm is not [declared], else nil.
private func leafAlgorithmMismatch(_ leaf: SecCertificate, declared: SignatureAlgorithm?, role: String) -> String? {
    guard let leafCertificate = registryCertificate(leaf) else {
        return "RECORD_ALG_UNSUPPORTED: \(role) leaf key is not a registry algorithm"
    }
    if let declared, leafCertificate.keyAlgorithm != declared {
        return "RECORD_ALG_UNSUPPORTED: \(role) leaf key is \(leafCertificate.keyAlgorithm.name), not the declared device algorithm \(declared.name)"
    }
    return nil
}

private var certValidationCache: [String: CertificateChainValidationResult] = [:]
private let certValidationCacheLock = NSLock()

func validateCertificateChain(
    _ chainPEM: String,
    created: Int64?,
    trustProfile: String,
    revocationManager: RevocationManager? = nil,
    validityAnchor: CertificateValidityAnchor = .created,
    trustedRoots: [SecCertificate] = pinnedRootCertificates
) -> CertificateChainValidationResult {
    // Only results against the pinned roots are cached.
    let usesPinnedRoots = trustedRoots.count == pinnedRootCertificates.count
        && zip(trustedRoots, pinnedRootCertificates).allSatisfy { CFEqual($0, $1) }
    let cacheKey: String?
    if revocationManager == nil && usesPinnedRoots {
        cacheKey = "\(chainPEM)|\(created ?? -1)|\(trustProfile)|\(validityAnchor)"
        certValidationCacheLock.lock()
        if let cached = certValidationCache[cacheKey!] {
            certValidationCacheLock.unlock()
            return cached
        }
        certValidationCacheLock.unlock()
    } else {
        cacheKey = nil
    }

    let result = validateCertificateChainInner(
        chainPEM,
        created: created,
        trustProfile: trustProfile,
        revocationManager: revocationManager,
        validityAnchor: validityAnchor,
        trustedRoots: trustedRoots
    )

    if let key = cacheKey {
        certValidationCacheLock.lock()
        certValidationCache[key] = result
        certValidationCacheLock.unlock()
    }

    return result
}

func validateCertificateChainInner(
    _ chainPEM: String,
    created: Int64?,
    trustProfile: String,
    revocationManager: RevocationManager? = nil,
    validityAnchor: CertificateValidityAnchor = .created,
    trustedRoots: [SecCertificate] = pinnedRootCertificates
) -> CertificateChainValidationResult {
    let certs = parsePEMChain(chainPEM)
    guard !certs.isEmpty else {
        return CertificateChainValidationResult(ok: false, reason: "Invalid certificate chain", certificates: [])
    }

    // dotluku "Signature Algorithms": every certificate's key and signature algorithm are registry
    // algorithms (they may differ per level; a signature algorithm is its issuer key's).
    for (index, cert) in certs.enumerated() where registryCertificate(cert) == nil {
        return CertificateChainValidationResult(ok: false, reason: "RECORD_ALG_UNSUPPORTED: Certificate at level \(index) does not use a registry signature algorithm (\(SignatureAlgorithms.namesDescription)) for its key and signature", certificates: [])
    }

    let requiredOU: String
    switch trustProfile {
    case "dev":
        requiredOU = "lukuid-dev"
    case "test":
        requiredOU = "lukuid-test"
    default:
        requiredOU = "lukuid-production"
    }

    // The environment OU belongs on the root-issued intermediate (the last certificate
    // that is not self-signed), matched exactly. "Any certificate after the first"
    // missed it when the intermediate signs directly (the CRL chain).
    let intermediate = certs.reversed().first { certificate in
        let subject = SecCertificateCopyNormalizedSubjectSequence(certificate) as Data?
        let issuer = SecCertificateCopyNormalizedIssuerSequence(certificate) as Data?
        return subject != issuer
    }
    let hasValidProfile = intermediate.map { certificateSubjectValues($0).contains(requiredOU) } ?? false
    if !hasValidProfile {
        return CertificateChainValidationResult(ok: false, reason: "Certificate chain does not match the requested trust profile: \(trustProfile)", certificates: [])
    }

    for i in 0..<certs.count {
        let current = certs[i]
        var verified = false
        if i + 1 < certs.count {
            if let issuer = registryCertificate(certs[i + 1]) {
                verified = verifyCertificateSignature(current, issuer: issuer)
            }
        } else {
            verified = trustedRoots.contains { root in
                guard let rootCertificate = registryCertificate(root) else { return false }
                return verifyCertificateSignature(current, issuer: rootCertificate)
            }
        }

        if !verified {
            return CertificateChainValidationResult(ok: false, reason: "Signature verification failed at chain level \(i)", certificates: [])
        }
    }

    if let rm = revocationManager {
        if !rm.hasVerifiedSnapshot() {
            return CertificateChainValidationResult(ok: false, reason: "No verified CRL available", certificates: [])
        }
        for cert in certs {
            if rm.isRevoked(certificate: cert) {
                let fp = extractRawPublicKey(from: cert).map { sha256Hex($0) } ?? "unknown"
                return CertificateChainValidationResult(ok: false, reason: "Certificate is revoked: \(fp)", certificates: [])
            }
        }
    }

    let temporalReference: Int64?
    switch validityAnchor {
    case .created:
        temporalReference = created
    case .dacNotBeforePlusGrace:
        temporalReference = certs.first.map { certificateValidity($0).validFrom + dacValidityAnchorGraceSeconds }
    }

    if let createdTs = temporalReference {
        for cert in certs {
            if !verifyTemporalBirth(cert, created: createdTs) {
                let range = certificateValidity(cert)
                return CertificateChainValidationResult(
                    ok: false,
                    reason: "Temporal birth check failed: created (\(createdTs)) is outside cert window [\(range.validFrom) - \(range.validTo)]",
                    certificates: []
                )
            }
        }
    }

    return CertificateChainValidationResult(ok: true, reason: nil, certificates: certs)
}

/// The certificate's TBS verified with the issuer key's registry algorithm; the certificate's
/// signatureAlgorithm must be exactly that algorithm.
private func verifyCertificateSignature(_ certificate: SecCertificate, issuer: RegistryCertificate) -> Bool {
    guard let subject = registryCertificate(certificate),
          subject.signatureAlgorithm == issuer.keyAlgorithm,
          let certData = SecCertificateCopyData(certificate) as Data?,
          let fields = try? ASN1Parser.extractCertificateFields(certData) else {
        return false
    }
    return issuer.keyAlgorithm.verify(publicKey: issuer.publicKey, signature: Data(fields.signature), message: Data(fields.tbs))
}

/// True when the certificate's registry-algorithm public key equals the raw key in [publicKeyBase64].
func publicKeyMatchesCertificateLeaf(_ certificate: SecCertificate, publicKeyBase64: String) -> Bool {
    guard let actual = registryCertificate(certificate),
          let expected = actual.keyAlgorithm.decodePublicKey(publicKeyBase64) else {
        return false
    }
    return actual.publicKey == expected
}

/// An authority signature (e.g. the signed CRL) verified with the certificate key's registry algorithm.
func verifyPayloadSignatureWithCertificate(
    _ certificate: SecCertificate,
    signatureBase64: String,
    payload: String
) -> Result<Void, DeviceTrustError> {
    guard let authority = registryCertificate(certificate) else {
        return trustFailure("", "RECORD_ALG_UNSUPPORTED: authority certificate key is not a registry signature algorithm")
    }
    guard let signature = authority.keyAlgorithm.decodeSignature(signatureBase64) else {
        return trustFailure("", "Signature is not a \(authority.keyAlgorithm.signatureBytes)-byte \(authority.keyAlgorithm.name) signature")
    }
    if authority.keyAlgorithm.verify(publicKey: authority.publicKey, signature: signature, message: Data(payload.utf8)) {
        return .success(())
    }
    return trustFailure("", "Signature verification failed against certificate public key")
}

func verifyExternalIdentity(_ inputs: ExternalIdentityInputs, revocationManager: RevocationManager? = nil) -> Result<Void, DeviceTrustError> {
    guard let signature = Data(base64Encoded: inputs.signature) else {
        return trustFailure(inputs.endorserID, "signature is not valid base64")
    }

    if inputs.certChainDer.isEmpty {
        return trustFailure(inputs.endorserID, "Certificate chain is empty")
    }

    var certs: [SecCertificate] = []
    for derBase64 in inputs.certChainDer {
        guard let der = Data(base64Encoded: derBase64),
              let cert = SecCertificateCreateWithData(nil, der as CFData) else {
            return trustFailure(inputs.endorserID, "Failed to parse X509 certificate in chain")
        }
        certs.append(cert)
    }

    // Revocation Check: Check every certificate in the chain
    if let rm = revocationManager {
        if !rm.hasVerifiedSnapshot() {
            return trustFailure(inputs.endorserID, "No verified CRL available")
        }
        for cert in certs {
            if rm.isRevoked(certificate: cert) {
                let fp = extractRawPublicKey(from: cert).map { sha256Hex($0) } ?? "unknown"
                return trustFailure(inputs.endorserID, "External identity certificate is revoked: \(fp)")
            }
        }
    }

    guard let rootData = SecCertificateCopyData(certs.last!) as Data? else {
        return trustFailure(inputs.endorserID, "Failed to read root certificate")
    }
    let actualRootFingerprint = sha256Hex(rootData).lowercased()
    if actualRootFingerprint != inputs.rootFingerprint.lowercased() {
        return trustFailure(inputs.endorserID, "Root fingerprint mismatch: expected \(inputs.rootFingerprint), got \(actualRootFingerprint)")
    }

    let payload = Data(inputs.expectedPayload.utf8)
    let explicitlyTrusted = inputs.trustedFingerprints.contains { $0.lowercased() == actualRootFingerprint }
    let lukuRoot = pinnedRootCertificates.contains { root in
        (SecCertificateCopyData(root) as Data?).map { sha256Hex($0) == actualRootFingerprint } ?? false
    }
    if lukuRoot {
        // Lukuroot exception: only for a leaf carrying the LukuID external-identity OID (unless the
        // auditor listed the root), and the whole chain under the LukuID root uses registry algorithms.
        guard explicitlyTrusted || certificateHasOID(certs[0], oid: "1.3.6.1.4.1.65432.1.4") else {
            return trustFailure(inputs.endorserID, "Root fingerprint \(actualRootFingerprint) is not in the trusted list")
        }
        for (index, cert) in certs.enumerated() {
            let issuer = index + 1 < certs.count ? certs[index + 1] : cert
            guard let issuerCertificate = registryCertificate(issuer),
                  verifyCertificateSignature(cert, issuer: issuerCertificate) else {
                return trustFailure(inputs.endorserID, "External identity certificate at level \(index) is not a valid registry-algorithm certificate")
            }
        }
        guard let leaf = registryCertificate(certs[0]),
              leaf.keyAlgorithm.verify(publicKey: leaf.publicKey, signature: signature, message: payload) else {
            return trustFailure(inputs.endorserID, "External identity signature verification failed")
        }
        return .success(())
    }

    guard explicitlyTrusted else {
        return trustFailure(inputs.endorserID, "Root fingerprint \(actualRootFingerprint) is not in the trusted list")
    }

    // Third-party roots are out of the LukuID signature profile and keep their issuers' algorithms.
    if verifyThirdPartySignature(signature: signature, payload: payload, certificate: certs[0]) {
        return .success(())
    }
    return trustFailure(inputs.endorserID, "External identity signature verification failed")
}

// MARK: - Third-party external identity signatures

/// Third-party external identities only: the algorithm comes from the certificate key, never from
/// the signature length. LukuID evidence never uses this path.
private func verifyThirdPartySignature(signature: Data, payload: Data, certificate: SecCertificate) -> Bool {
    if let registry = registryCertificate(certificate) {
        return registry.keyAlgorithm.verify(publicKey: registry.publicKey, signature: signature, message: payload)
    }
    guard let certData = SecCertificateCopyData(certificate) as Data?,
          let algorithms = try? ASN1Parser.extractCertificateAlgorithms(certData) else { return false }
    let ed25519OID = Data([0x06, 0x03, 0x2b, 0x65, 0x70])
    let ecPublicKeyOID = Data([0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01])
    if algorithms.publicKeyAlgorithm.range(of: ed25519OID) != nil {
        guard let key = try? Curve25519.Signing.PublicKey(rawRepresentation: algorithms.publicKey) else { return false }
        return key.isValidSignature(signature, for: payload)
    }
    if algorithms.publicKeyAlgorithm.range(of: ecPublicKeyOID) != nil, let secKey = importPublicKey(algorithms.publicKey) {
        var error: Unmanaged<CFError>?
        let alg: SecKeyAlgorithm = .ecdsaSignatureMessageX962SHA256
        if SecKeyVerifySignature(secKey, alg, payload as CFData, signature as CFData, &error) { return true }
        if signature.count == 64, let derSig = derSignature(from: signature),
           SecKeyVerifySignature(secKey, alg, payload as CFData, derSig as CFData, &error) {
            return true
        }
    }
    return false
}

private func derSignature(from raw: Data) -> Data? {
    guard raw.count == 64 else { return nil }
    let r = raw.subdata(in: 0..<32)
    let s = raw.subdata(in: 32..<64)
    
    func makeInteger(_ data: Data) -> Data {
        var idx = 0
        while idx < data.count && data[idx] == 0 {
            idx += 1
        }
        if idx == data.count {
            return Data([0x02, 0x01, 0x00])
        }
        
        let sub = data.subdata(in: idx..<data.count)
        if sub[0] >= 0x80 {
            var res = Data([0x02, UInt8(sub.count + 1), 0x00])
            res.append(sub)
            return res
        } else {
            var res = Data([0x02, UInt8(sub.count)])
            res.append(sub)
            return res
        }
    }
    
    let rDer = makeInteger(r)
    let sDer = makeInteger(s)
    
    var der = Data([0x30, UInt8(rDer.count + sDer.count)])
    der.append(rDer)
    der.append(sDer)
    return der
}

private func importPublicKey(_ data: Data) -> SecKey? {
    let attributes: [CFString: Any] = [
        kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
        kSecAttrKeyClass: kSecAttrKeyClassPublic,
        kSecAttrKeySizeInBits: 256
    ]
    return SecKeyCreateWithData(data as CFData, attributes as CFDictionary, nil)
}

// MARK: - Helper Functions

private func parsePEMChain(_ pem: String) -> [SecCertificate] {
    let pattern = "-----BEGIN CERTIFICATE-----([^-]+)-----END CERTIFICATE-----"
    let regex = try? NSRegularExpression(pattern: pattern, options: [])
    let nsString = pem as NSString
    let matches = regex?.matches(in: pem, options: [], range: NSRange(location: 0, length: nsString.length)) ?? []
    
    return matches.compactMap { match in
        let base64 = nsString.substring(with: match.range(at: 1))
            .replacingOccurrences(of: "\n", with: "")
            .replacingOccurrences(of: "\r", with: "")
            .replacingOccurrences(of: " ", with: "")
        guard let data = Data(base64Encoded: base64) else { return nil }
        return SecCertificateCreateWithData(nil, data as CFData)
    }
}

internal func extractRawPublicKey(from cert: SecCertificate) -> Data? {
    if let key = SecCertificateCopyKey(cert) {
        var error: Unmanaged<CFError>?
        if let data = SecKeyCopyExternalRepresentation(key, &error) as Data? {
            // For Ed25519, Security framework returns the raw 32 bytes
            // For P-256, it returns 65 bytes (0x04 + X + Y)
            return data
        }
    }
    // Fallback: extract SPKI manually if SecKey fails (e.g. for ML-DSA which Security doesn't know)
    guard let certData = SecCertificateCopyData(cert) as Data? else { return nil }
    return try? ASN1Parser.extractPublicKey(certData)
}

private func certificateHasOID(_ cert: SecCertificate, oid: String) -> Bool {
    guard let data = SecCertificateCopyData(cert) as Data? else { return false }
    // OID 1.3.6.1.4.1.65432.1.4 encoded in DER
    // 1.3.6.1.4.1 -> 2b 06 01 04 01
    // 65432 -> 83 ff 18
    // .1.4 -> 01 04
    // Combined: 2b 06 01 04 01 83 ff 18 01 04
    let oidBytes = Data([0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0xff, 0x18, 0x01, 0x04])
    return data.range(of: oidBytes) != nil
}

private func verifyTemporalBirth(_ cert: SecCertificate, created: Int64) -> Bool {
    let range = certificateValidity(cert)
    return created >= range.validFrom && created <= range.validTo
}

private func certificateSubjectValues(_ cert: SecCertificate) -> [String] {
    let certData = SecCertificateCopyData(cert) as Data
    return (try? ASN1Parser.extractSubjectValues(certData)) ?? []
}

private func certificateValidity(_ cert: SecCertificate) -> (validFrom: Int64, validTo: Int64) {
    let certData = SecCertificateCopyData(cert) as Data
    return (try? ASN1Parser.extractValidityRange(certData)) ?? (Int64.min, Int64.max)
}

internal func sha256Hex(_ data: Data) -> String {
    SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
}
