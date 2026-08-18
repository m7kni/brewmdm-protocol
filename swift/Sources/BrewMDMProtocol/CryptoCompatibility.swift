#if canImport(CryptoKit)
import CryptoKit

typealias BrewMDMCryptoSHA256 = CryptoKit.SHA256
#else
import Crypto

typealias BrewMDMCryptoSHA256 = Crypto.SHA256
#endif
