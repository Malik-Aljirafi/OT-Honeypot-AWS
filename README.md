# OT Honeypot on AWS

I put a fake Siemens factory controller on the internet to see who would find it and what they would try.

**In 20.5 hours it received 61 visits from 53 addresses.** Eight were attack attempts, all aimed at the web page. Visitors to the factory ports only asked what the device was. None tried to change a value.

![What web visitors did](web_visits.png)
![What factory-port visitors did](ot_visits.png)

## Top findings

1. **The factory ports drew reconnaissance, not attacks.** 16 visits reached Modbus or S7, and 10 sent valid industrial messages. All 12 Modbus requests asked the device to identify itself (functions 43 and 17). There were no write commands.
2. **Botnets attacked the web page without checking what it was.** One request matched the Mozi botnet's known attack on Netgear routers. Three visits carried the Androxgh0st malware marker described in a CISA/FBI advisory. Neither could work on this device.
3. **Someone was hunting for cloud secrets.** A tool calling itself `AWSHunterPro/1.0` tried 15 locations for `.env` files, which often hold passwords and cloud keys.

The first visitor arrived after 23 minutes. The first factory-port visitor took 4 hours.

## How it works

```mermaid
flowchart LR
    A[Internet] -->|80, 102, 502| B[EC2: Conpot in Docker]
    B -->|logs copied over SSH| C[My laptop]
    C --> D[Private S3 bucket]
    C --> E[analyze.py]
```

| Part | Purpose |
|---|---|
| EC2 + Docker | Runs Conpot, which imitates a Siemens S7-200 controller |
| VPC + security group | Isolates the server and controls access |
| S3 | Private, encrypted copy of the logs |
| CloudTrail | Records changes made in my AWS account |
| Python | Parses the logs, labels each visit and draws the charts |

## Security decisions

I assumed the honeypot would be broken into, so:

- It has its own VPC with nothing else in it
- It has no AWS permissions, so there are no cloud credentials to steal
- New outbound connections are blocked, so it can't be used to attack others
- SSH is limited to my IP address and needs a key
- Logs are pulled from the server, so it never needs access to S3

## What went wrong

Conpot froze after 20.5 hours. Docker still showed the container as "Up", but it was using 102% CPU and answering nobody. The last log entry was a second Modbus connection from one visitor, which probably triggered a bug in this old version.

I lost about 28 hours of data before I noticed. I restarted it and added a health check that requests the page every 10 minutes and restarts Conpot if there is no answer. **Lesson: "running" is not the same as "working".**

## MITRE ATT&CK mapping

| Behavior | Technique |
|---|---|
| Asking the controller to identify itself | T0888 Remote System Information Discovery (ICS) |
| Command injection on the web page | T1190 Exploit Public-Facing Application |
| Looking for `.env` files | T1552.001 Credentials In Files |

## Limitations

- This is a small sample: one server, one region, under a day
- Country shows where an address is registered, not who was behind it
- Conpot's default page is recognizable, so careful attackers may have spotted it
- Some scanners identify themselves, but those names can be faked
- "Visits" are Conpot sessions. Six more addresses sent web data it could not read, and they are not counted

## Run it

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python3 analyze.py your-log-file.log --start "2026-12-26 18:45"
```

Raw logs are not included because they contain my own IP address.
To leave your own visits out, list your addresses in `exclude_ips.txt`, one per line.

## References

- [CISA/FBI advisory on Androxgh0st (AA24-016A)](https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-016a)
- [IBM X-Force on the Mozi botnet](https://www.ibm.com/think/x-force/botnet-attack-mozi-mozied-into-town)
- [Conpot](https://github.com/mushorg/conpot)
