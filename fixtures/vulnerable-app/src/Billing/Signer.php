<?php

namespace Acme\Billing;

use Firebase\JWT\JWT;

final class Signer
{
    public function newKeyPair(): \OpenSSLAsymmetricKey
    {
        return openssl_pkey_new([
            'private_key_bits' => 2048,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);
    }

    public function signInvoice(string $xml, $privateKey): string
    {
        openssl_sign($xml, $signature, $privateKey, OPENSSL_ALGO_SHA1);
        return base64_encode($signature);
    }

    public function sealForBank(string $data, $bankPublicKey): string
    {
        openssl_public_encrypt($data, $sealed, $bankPublicKey, OPENSSL_PKCS1_OAEP_PADDING);
        return $sealed;
    }

    public function legacyPasswordHash(string $password): string
    {
        return md5($password);
    }

    public function documentId(string $doc): string
    {
        return sha1($doc);
    }

    public function contentDigest(string $doc): string
    {
        // md5( was used here before 2022
        return hash('sha256', $doc);
    }

    public function encryptArchive(string $data, string $key, string $iv): string
    {
        return openssl_encrypt($data, 'des-ede3-cbc', $key, 0, $iv);
    }

    public function encryptExport(string $data, string $key, string $iv): string
    {
        return openssl_encrypt($data, 'aes-128-cbc', $key, 0, $iv);
    }

    public function apiToken(array $claims, string $key): string
    {
        return JWT::encode($claims, $key, 'RS256');
    }
}
