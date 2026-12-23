### 3.5.0-20261222 ISO image released on 2026/12/23


### Download and Verify

3.5.0-20261222 ISO image:  
https://download.securityonion.net/file/securityonion/securityonion-3.5.0-20261222.iso
 
MD5: C7B32667E88E3F6D0E279B1EE9DF52A4  
SHA1: D3B70059C6E258234BABB2BFCC14541AA9D5DD0A  
SHA256: 9E6811671E4C99CC33278BAEDFBC60A39DD637369724832744A147B5355554DC  

Signature for ISO image:  
https://github.com/Security-Onion-Solutions/securityonion/raw/3/main/sigs/securityonion-3.5.0-20261222.iso.sig

Signing key:  
https://raw.githubusercontent.com/Security-Onion-Solutions/securityonion/3/main/KEYS  

For example, here are the steps you can use on most Linux distributions to download and verify our Security Onion ISO image.

Download and import the signing key:  
```
wget https://raw.githubusercontent.com/Security-Onion-Solutions/securityonion/3/main/KEYS -O - | gpg --import -  
```

Download the signature file for the ISO:  
```
wget https://github.com/Security-Onion-Solutions/securityonion/raw/3/main/sigs/securityonion-3.5.0-20261222.iso.sig
```

Download the ISO image:  
```
wget https://download.securityonion.net/file/securityonion/securityonion-3.5.0-20261222.iso
```

Verify the downloaded ISO image using the signature file:  
```
gpg --verify securityonion-3.5.0-20261222.iso.sig securityonion-3.5.0-20261222.iso
```

The output should show "Good signature" and the Primary key fingerprint should match what's shown below:
```
gpg: Signature made Tue 22 Dec 2026 02:04:00 PM EST using RSA key ID FE507013
gpg: Good signature from "Security Onion Solutions, LLC <info@securityonionsolutions.com>"
gpg: WARNING: This key is not certified with a trusted signature!
gpg:          There is no indication that the signature belongs to the owner.
Primary key fingerprint: C804 A93D 36BE 0C73 3EA1  9644 7C10 60B7 FE50 7013
```

If it fails to verify, try downloading again. If it still fails to verify, try downloading from another computer or another network.

Once you've verified the ISO image, you're ready to proceed to our Installation guide:  
https://securityonion.net/docs/installation
