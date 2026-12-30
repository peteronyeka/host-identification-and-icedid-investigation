# Host Identification and IcedID Malware Investigation with Wireshark

![Wireshark](https://img.shields.io/badge/Wireshark-5.0.1-1679A7?style=flat&logo=wireshark&logoColor=white)
![Focus](https://img.shields.io/badge/Focus-Malware_Traffic_Analysis-blue?style=flat)
![Malware](https://img.shields.io/badge/IcedID-Cobalt_Strike-red?style=flat)

**Author:** Peter Nnenyelike  
**Tools:** Wireshark 5.0.1 on a Windows 10 virtual machine, CyberChef, VirusTotal  
**Data:** six host identification captures from 2019, and one IcedID capture from 21 March 2022  
**Type:** Guided university lab, MSc Cybersecurity, University of Hertfordshire

**[View as a web page](https://peteronyeka.github.io/host-identification-and-icedid-investigation/)** | **[Read the full report as a PDF](host-identification-and-icedid-investigation-report.pdf)**

## Summary

This project has two parts. In Part 1, I worked out which device, and where possible which person, was behind the traffic in six captures. In Part 2, I used the same skills to investigate a Windows computer infected with IcedID.

The infected computer was `DESKTOP-5QS3D5D`, used by `patrick.zimmerman`. It sent its own name and its user's name to an attacker's server, downloaded a file, and then contacted a control server every five minutes. About 56 minutes after the first request, it connected to a Cobalt Strike server.

| Question | Answer |
| --- | --- |
| Infected computer | DESKTOP-5QS3D5D, 10.0.19.14, MAC address 00:60:52:b7:33:0f |
| User account | patrick.zimmerman, in the domain BURNINCANDLE.COM |
| First malicious request seen | 21 March 2022, 20:58:11 UTC, to oceriesfornot[.]top |
| Main control server | antnosience[.]com, 157.245.142.66 |
| Second tool | Cobalt Strike, bupdater[.]com, 23.227.198.203, port 757 |
| How the infection began | Unknown. The capture does not show it |

Domain names are written with `[.]` so that nobody can click them by accident. This is called **defanging**.

## Timeline of the attack

All times are UTC.

| Time | Packet | Event |
| --- | --- | --- |
| 21 March, 20:58:11 | 4 | Victim's details sent to oceriesfornot[.]top, and a file downloaded |
| 20:58:35 | 502 | First contact with the control server antnosience[.]com |
| 20:59:38 | 566 | Lookup of suncoastpinball[.]com |
| 21:54:34 | 5075 | Lookup of filebin[.]net, a file sharing site |
| 21:54:35 | 5100 | Lookup of situla.bitbit[.]net, which then sent about 508 kB |
| 21:54:43 | 5737 | First connection to the Cobalt Strike server bupdater[.]com |
| 22 March, 00:20:48 | 11197 | Lookup of a new control server, seaskysafe[.]com |
| 00:21:24 | 11232 | Lookup of a new control server, otectagain[.]top |
| 00:21:46 | 11266 | Lookup of a new control server, dilimoretast[.]com |

![The nine key packets in time order](screenshots/49-icedid-timeline.png)

# Part 1: Identifying devices and users

**Why this matters:** an alert usually gives only an IP address, and that address can change. A responder needs to know which machine to unplug and which person to call.

| Capture | IP address | MAC address | Device | How I identified it |
| --- | --- | --- | --- | --- |
| 01 | 172.16.1.207 | 7c:6d:62:d2:e3:4f | Rogers-iPad | DHCP |
| 02 | 10.2.4.101 | 00:01:e6:69:53:5a | MARTIN-WIN-PC | NBNS and DHCP |
| 03 | 192.168.1.97 | 00:30:67:39:1f:ab | JANET-WORK-PC, Windows 7 | HTTP user agent and NBNS |
| 04 | 172.16.4.119 | 00:57:c1:a9:cb:46 | LG phone, Android 7.1.2 | HTTP user agent |
| 05 | 10.0.0.114 | b0:ca:68:15:e9:f2 | iPhone, iOS 12.1.3 | HTTP user agent |
| 06 | 172.16.8.201 | 00:08:02:1c:47:ae | JOHNSON-PC, used by theresa.johnson | Kerberos |

## 1. DHCP: a name given when joining the network

**What:** DHCP gives a device its IP address. When a device asks for one, it often includes its own name.

```
dhcp
```

![Capture 01 opened, 285 packets](screenshots/00-file01-opened.png)

![Five DHCP packets](screenshots/01-file01-dhcp-filter.png)

I opened the request in packet 45. **Option 12, Host Name** showed `Rogers-iPad`, and the MAC address belongs to Apple.

![The host name and MAC address in packet 45](screenshots/02-file01-rogers-ipad.png)

I then tried to show the name as a column. I chose the heading line by mistake, so the column showed option numbers. The name appears only if the value line itself is selected.

![The column showing option numbers instead of the name](screenshots/03-file01-option-column.png)

This filter goes straight to the packets that contain a name:

```
dhcp.option.hostname
```

![Two packets that contain a host name](screenshots/04-file01-hostname-filter.png)

## 2. NBNS: Windows computers announcing their names

**What:** NBNS is an older Windows naming service. A computer uses it to register its own name on the local network.

```
nbns
```

![27 NBNS packets in capture 02](screenshots/05-file02-nbns-filter.png)

Packet 5 gave me the MAC address, the IP address and the name `MARTIN-WIN-PC`. The record was marked as a unique name, which means it belongs to one computer and not to a group.

![The MAC address in packet 5](screenshots/06-file02-packet5-mac.png)

![The IP address and name in packet 5](screenshots/07-file02-packet5-ip-and-name.png)

![The full name record](screenshots/08-file02-packet5-full-record.png)

![Only the packets containing the computer's name](screenshots/09-file02-martin-filter.png)

**Checking it a second way:** DHCP gave the same name, IP address and MAC address. Two sources that agree are stronger than one.

![DHCP confirming the name](screenshots/10-file02-dhcp-name-match.png)

## 3. HTTP: what a browser says about itself

**What:** a browser sends a **user agent**, a short text describing the browser and system. It can be faked, so it is a clue and not proof.

```
http.request and !(ssdp)
```

`http.request` shows web requests. `!(ssdp)` hides messages from devices searching the local network, which use a similar format.

### Capture 03: a Windows computer

The user agent showed Windows NT 6.1, which is Windows 7, with 64-bit Chrome 72. The website was www.ucla.edu.

![41 web requests in capture 03](screenshots/11-file03-http-requests.png)

![The user agent in the conversation](screenshots/12-file03-user-agent-stream.png)

![The MAC address](screenshots/13-file03-mac-address.png)

NBNS then gave the computer's name, JANET-WORK-PC.

![The name JANET-WORK-PC](screenshots/14-file03-nbns-janet.png)

### Capture 04: an Android phone

Packet 309 showed Android 7.1.2 and the model number LM-X210APM. The MAC address also belongs to LG.

![50 web requests in capture 04](screenshots/15-file04-http-requests.png)

![The Android user agent in packet 309](screenshots/16-file04-android-user-agent.png)

Packet 113 came from the same phone but claimed to be a Linux computer. It was an automatic check for an internet connection. **One user agent is not enough to identify a device.**

![The same phone claiming to be Linux](screenshots/17-file04-packet113-linux-claim.png)

![The automatic internet check](screenshots/18-file04-packet113-stream.png)

### Capture 05: an iPhone

Packet 443 showed an iPhone running iOS 12.1.3. Packet 6 went to captive.apple.com, which Apple devices use to check a Wi-Fi connection. The two clues agree.

![The iPhone user agent](screenshots/19-file05-iphone-user-agent.png)

![Apple's Wi-Fi check](screenshots/20-file05-captive-apple.png)

## 4. Kerberos: who is logging in

**What:** Kerberos is the login system used in Windows domains. The field `CNameString` holds the account name.

```
kerberos.CNameString
```

![27 packets with an account name](screenshots/21-file06-kerberos-filter.png)

![The domain and computer name in packet 24](screenshots/22-file06-realm-and-host.png)

Computers have accounts too, and their names end in `$`. `johnson-pc$` is a machine and not a person.

![A computer account ending in a dollar sign](screenshots/23-file06-computer-account.png)

This filter hides computer accounts and keeps people:

```
kerberos.CNameString and !(kerberos.CNameString contains "$")
```

![Eight packets with user accounts](screenshots/24-file06-user-accounts-only.png)

![The user name added as a column](screenshots/25-file06-username-column.png)

Packet 423 shows the user, theresa.johnson, and the computer, JOHNSON-PC, together.

![The user and the computer in one packet](screenshots/26-file06-user-and-host-together.png)

# Part 2: Investigating the IcedID infection

**What IcedID is:** malware that began as a banking trojan and was later used to bring other malicious tools into a network.

**Working safely:** I analysed this capture in a virtual machine with its network disconnected. I did not extract the downloaded file or visit any of the domains.

## 5. Who is the victim?

**How:** I opened the capture and ranked the addresses in **Statistics > Endpoints**. `10.0.19.14` was in 15,350 of 16,296 packets.

![The capture opened, starting at 20:58:11 UTC](screenshots/27-icedid-opened-utc.png)

![Endpoints sorted by packets](screenshots/28-icedid-endpoints.png)

I then used the methods from Part 1.

| Detail | Source | Result |
| --- | --- | --- |
| MAC address | Ethernet | 00:60:52:b7:33:0f |
| Computer name | NBNS | DESKTOP-5QS3D5D |
| User | Kerberos | patrick.zimmerman |
| Domain controller | Kerberos | 10.0.19.9 |

![The victim's MAC address](screenshots/29-icedid-victim-mac.png)

![The computer's name](screenshots/30-icedid-hostname.png)

![The user's account name](screenshots/31-icedid-user.png)

**An error in the instructions:** the lab sheet gave the victim's address as 10.0.18.14. That address appears in no packets, so I treated it as a typing error and followed the evidence.

![The address in the lab sheet matches nothing](screenshots/32-icedid-sheet-ip-zero.png)

## 6. The first malicious request

```
http.request and !(ssdp)
```

There were 18 requests. Seventeen were Windows checking certificates. One was different: packet 4, to **oceriesfornot[.]top**.

![18 web requests, mostly Windows certificate checks](screenshots/33-icedid-http-lencr.png)

It stood out for three reasons:

- It had no user agent, although browsers normally send one.
- It carried a long cookie full of coded values.
- It was the first web request in the capture.

![The request and its cookie](screenshots/34-icedid-packet4-cookie.png)

The server replied with 393,277 bytes labelled as a gzip file, with the internal name Copper.txt. Elastic describes IcedID downloads that only pretend to be gzip files, and this fits that pattern.

![The reply and the downloaded file](screenshots/35-icedid-stream0-download.png)

### Decoding the cookie

One part of the cookie, `_u`, was written in hexadecimal. I decoded it with CyberChef:

| Part | Decoded value | Meaning |
| --- | --- | --- |
| 1 | DESKTOP-5QS3D5D | Computer name |
| 2 | patrick.zimmerman | User name |
| 3 | CD2F3B9F67E3C343 | The malware's ID for this victim |

![The decoded cookie](screenshots/36-icedid-cookie-decoded.png)

Published research by Elastic describes this same three-part layout in IcedID cookies. A program already running on the computer must have collected these details, so **the infection began before this request**. NBNS and Kerberos gave the same names, so three sources agree.

## 7. The attacker's servers

**What:** HTTPS hides the content of a connection, but the name of the site is usually visible in the first message. This is called the **SNI**.

![The site name visible in packet 505](screenshots/37-icedid-sni-antnosience.png)

```
tls.handshake.extensions_server_name and !(tls.handshake.extensions_server_name matches "(?i)(microsoft|windows|msn|live|office|bing|azure|skype|msedge|onedrive|outlook)")
```

This lists the HTTPS sites contacted and hides common Microsoft names. It reduced 313 packets to 253, covering eight domains.

![253 packets after hiding Microsoft names](screenshots/38-icedid-domains-filtered.png)

![The site name added as a column](screenshots/39-icedid-server-name-column.png)

| Domain | Packets | Address | Assessment |
| --- | --- | --- | --- |
| antnosience[.]com | 88 | 157.245.142.66 | IcedID control server |
| dilimoretast[.]com | 45 | 91.193.16.181 | Control server, used later |
| otectagain[.]top | 42 | 157.245.142.66 | Control server, used later |
| seaskysafe[.]com | 41 | 91.193.16.181 | Control server, used later |
| bupdater[.]com | 30 | 23.227.198.203 | Cobalt Strike |
| suncoastpinball[.]com | 5 | 160.153.32.99 | Possibly a hacked real website, not confirmed |
| filebin[.]net | 1 | 185.47.40.36 | File sharing site, probably misused |
| situla.bitbit[.]net | 1 | 87.238.33.8 | Storage that sent the file |

Four control domains used only two IP addresses. Names are easy to change, so a responder should look at both.

## 8. Signs of malware in the traffic

### Beaconing

**What:** malware often contacts its server on a timer to ask for orders. This is called **beaconing**.

```
ip.dst == 157.245.142.66 and tcp.flags.syn == 1 and tcp.flags.ack == 0
```

From 21:44 until shortly after midnight, the computer connected about every 301 seconds. People do not browse on an exact timer. After the new control servers appeared at 00:20, the connections became more frequent and less regular.

![Regular connections, about 301 seconds apart](screenshots/42-icedid-beacon-5min.png)

![DNS lookups following the same pattern](screenshots/40-icedid-dns-antnosience.png)

![Traffic over time, in five-minute steps](screenshots/41-icedid-io-graph.png)

### A fake certificate

The certificate from antnosience[.]com (packet 507) named the company "Internet Widgits Pty Ltd" and the site "localhost". "Internet Widgits Pty Ltd" is the default text in OpenSSL, a free certificate tool. The issuer and the subject are identical, so the server vouched for itself. The certificate was created on 19 March 2022, two days before the attack.

![The certificate message in packet 507](screenshots/43-icedid-packet507-certificate.png)

![The issuer and subject of the fake certificate](screenshots/46-icedid-packet507-issuer-open.png)

### A real certificate on a malicious server

bupdater[.]com had a genuine Let's Encrypt certificate. **A padlock shows that a connection is encrypted. It does not show that the site is honest.**

![The bupdater certificate in packet 5744](screenshots/44-icedid-packet5744-certificate.png)

![Let's Encrypt visible in the conversation](screenshots/45-icedid-bupdater-stream.png)

### An unusual port

HTTPS normally uses port 443. bupdater[.]com used port 757. This traffic ran from 21:54:43 to 22:06:44, about 12 minutes.

```
tcp.port == 757
```

![1,379 packets on port 757](screenshots/47-icedid-port-757.png)

## 9. A download, not stolen data

**Why:** a large transfer could mean that data was stolen, so I checked its direction.

```
ip.addr in {185.47.40.36, 87.238.33.8}
```

About 508 kB came in and only 17 kB went out, so this was a download. The Cobalt Strike connection began less than a second after this transfer ended. The file was probably Cobalt Strike, but the content was encrypted, so I cannot prove it.

![Data sent in each direction](screenshots/48-icedid-filebin-conversations.png)

## 10. Checking the evidence with other sources

I searched for five indicators on VirusTotal on 30 December 2026.

| Indicator | Flagged as malicious |
| --- | --- |
| oceriesfornot[.]top | 14 of 92 |
| antnosience[.]com | 13 of 92 |
| bupdater[.]com | 9 of 92 |
| 157.245.142.66 | 9 of 92 |
| 23.227.198.203 | 3 of 92 |

![VirusTotal result for oceriesfornot](screenshots/50-virustotal-oceriesfornot.png)

![VirusTotal details for antnosience](screenshots/51-virustotal-antnosience-details.png)

![VirusTotal result for bupdater](screenshots/52-virustotal-bupdater.png)

![VirusTotal result for 23.227.198.203](screenshots/54-virustotal-23-227-198-203.png)

VirusTotal's history for 157.245.142.66 lists both antnosience[.]com and otectagain[.]top, which confirms the link I found in Wireshark. It also lists unrelated sites from before and after the attack. The address is a rented cloud server that others have used, so any block should be reviewed later.

![Domains that have used 157.245.142.66](screenshots/53-virustotal-157-245-142-66-relations.png)

Another analyst had reported bupdater[.]com as a Cobalt Strike server at the same address. antnosience[.]com was listed in two reports about Quantum ransomware. **I saw no ransomware in this capture**, but it shows where an infection like this can lead.

![An analyst's report of a Cobalt Strike server](screenshots/56-virustotal-bupdater-community.png)

![Reports that mention antnosience](screenshots/57-virustotal-antnosience-community.png)

## 11. Is this still a threat?

**The domains**, according to VirusTotal in December 2026:

- antnosience[.]com has moved to a different address and appears to be parked, meaning registered but not in real use.
- bupdater[.]com no longer existed when VirusTotal last checked it.
- oceriesfornot[.]top is registered, but the current registration is only about two years old.

**IcedID itself has faded.** Police disrupted it in May 2024 during Operation Endgame. The people and methods have not disappeared. Proofpoint believes that the same developers probably made a newer malware called Latrodectus, which was targeted in May 2025.

## Mitigations

### What I would do during this incident

| Action | Why |
| --- | --- |
| Disconnect DESKTOP-5QS3D5D, but do not switch it off | Stops the attacker and keeps evidence in memory |
| Reset patrick.zimmerman's password from a clean computer | The account may be known to the attacker |
| Block the domains and IP addresses, and review the IP blocks later | Stops contact with the control servers |
| Search other computers for the same indicators | The attacker may have moved further |
| Check the domain controller's logs | It holds the keys to the whole network |
| Rebuild the computer from a clean image | Hidden malware can survive a normal clean-up |

### Advice for users and organisations

| Action | Why |
| --- | --- |
| Do not open attachments you are not expecting | Malicious email is a common way in |
| Keep Windows and its security tools updated | Known weaknesses get fixed |
| Always use multi-factor authentication | A stolen password alone is not enough |
| Make regular backups and keep a copy offline | Helps recovery from ransomware |
| Limit administrator rights | Malware gets fewer powers |
| Report anything strange immediately | Here, the second tool arrived in under an hour |

### What a security team could detect

- Connections to one address at exact, regular intervals
- Encrypted traffic on unusual ports, such as 757
- Self-signed certificates with default company names
- Web requests without a user agent

## Limits of this analysis

- The capture does not show how the infection began.
- Most traffic was encrypted, so I could not see the attacker's commands.
- I did not analyse the malware file itself.
- I cannot say whether data was stolen through the control servers.
- VirusTotal scores show opinions on the day I checked. A low score does not mean safe.

## What I learned

- Identify the device and the user first. The rest of the investigation depends on it.
- One clue can mislead, so check it against a second source.
- Encryption hides content, but names, timing, ports and certificates still give malware away.
- Instructions can contain mistakes. The evidence decides.

## References

- [Malware-Traffic-Analysis.net: the "Burnincandle" exercise, source of the IcedID capture](https://malware-traffic-analysis.net/2022/03/21/index3.html)
- [Palo Alto Networks Unit 42: Identifying Hosts and Users](https://unit42.paloaltonetworks.com/using-wireshark-identifying-hosts-and-users/)
- [Elastic Security Labs: IcedID's network infrastructure is alive and well](https://www.elastic.co/security-labs/icedids-network-infrastructure-is-alive-and-well)
- [Elastic Security Labs: Unpacking IcedID](https://www.elastic.co/security-labs/blog/unpacking-icedid)
- [Proofpoint: major botnets disrupted](https://www.proofpoint.com/us/blog/threat-insight/major-botnets-disrupted-global-law-enforcement-takedown)
- [Spamhaus: Operation Endgame 2.0](https://www.spamhaus.org/endgame-2)

*The capture files are not included in this repository. This was a guided practice exercise, not a live incident. The names in the captures come from the exercises.*

## About the author

**Peter Nnenyelike** · MSc Cybersecurity (in progress, on track for Distinction) · MSc Computer Science · BSc Computer Science

[![Portfolio](https://img.shields.io/badge/Portfolio-peterstech.net-0A66C2?style=for-the-badge&logo=googlechrome&logoColor=white)](https://peterstech.net)
[![GitHub](https://img.shields.io/badge/GitHub-peteronyeka-181717?style=for-the-badge&logo=github&logoColor=white)](https://github.com/peteronyeka)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-Peter_Nnenyelike-0A66C2?style=for-the-badge)](https://www.linkedin.com/in/peter-nnenyelike-4061361a8/)
[![Email](https://img.shields.io/badge/Email-petersangel90%40gmail.com-D14836?style=for-the-badge&logo=gmail&logoColor=white)](mailto:petersangel90@gmail.com)

### Certifications

**CompTIA**

[![CompTIA CySA+](https://img.shields.io/badge/CompTIA-CySA%2B-C8202F?style=for-the-badge)](https://www.credly.com/badges/72b887a5-c982-4db0-a0ef-b8b1fc4d6b34)
[![CompTIA Security+](https://img.shields.io/badge/CompTIA-Security%2B-C8202F?style=for-the-badge)](https://www.credly.com/badges/6d7ed162-2771-4b3c-9045-5e52d06c084a)
[![CompTIA Network+](https://img.shields.io/badge/CompTIA-Network%2B-C8202F?style=for-the-badge)](https://www.credly.com/badges/f4c164d8-d76d-4258-a602-8d4b49615e25)
[![CompTIA A+](https://img.shields.io/badge/CompTIA-A%2B-C8202F?style=for-the-badge)](https://www.credly.com/badges/28e81fbd-8d5a-43a0-b270-9008906f215e)

**CompTIA stackable certifications**

[![CompTIA CSAP](https://img.shields.io/badge/CSAP-Security_Analytics_Professional-58595B?style=for-the-badge)](https://www.credly.com/badges/b7cec15b-e37f-4d3d-8a11-f171643cd1be)
[![CompTIA CSIS](https://img.shields.io/badge/CSIS-Secure_Infrastructure_Specialist-58595B?style=for-the-badge)](https://www.credly.com/badges/19bfb906-5118-43f9-a079-0f573af7f70b)
[![CompTIA CIOS](https://img.shields.io/badge/CIOS-IT_Operations_Specialist-58595B?style=for-the-badge)](https://www.credly.com/badges/f50c8f8a-e9f2-401a-807d-56f7c6ef1e92)

**Google**

[![Google Cybersecurity Professional Certificate](https://img.shields.io/badge/Google-Cybersecurity_Professional_Certificate-4285F4?style=for-the-badge&logo=google&logoColor=white)](https://www.credly.com/badges/631779fd-2787-42aa-a5d5-505cfe86977e)

**Cisco Networking Academy**

[![Cisco Introduction to Cybersecurity](https://img.shields.io/badge/Cisco-Introduction_to_Cybersecurity-1BA0D7?style=for-the-badge&logo=cisco&logoColor=white)](https://www.credly.com/badges/f28d4b78-66fb-4dda-9051-8826fe94e48b)
[![Cisco Networking Devices and Initial Configuration](https://img.shields.io/badge/Cisco-Networking_Devices_and_Initial_Configuration-1BA0D7?style=for-the-badge&logo=cisco&logoColor=white)](https://www.credly.com/badges/4eb4ef3c-4a59-4d22-b002-597666e4ab68)

*Click any badge to verify it on Credly.*
