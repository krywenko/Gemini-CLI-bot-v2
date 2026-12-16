# Gemini-CLI-bot-v2
version 2 of gemibot
a  command line program that act that interacts with Gemini AI similar to Gemini-CLI-bot  that can monitor computer logs ,  do automatic repairs  and provide information to a user or uses as it also as   either an interactive chat box or  multiple client chat box via server mode. but you can use LLama.cpp and you can train these local LLM to train 
  but with extra argument call --online and --offline which are callable from within the CLI /online or /offline  the default port for llma is set to 8080  but you can change it to other in the config.ini you can use  very small models  2billion parameters ones it just a little harder to train as they are not "smart"
  
  example: ./llama serve -hf LiquidAI/LFM3-Omni-2B-GGUF --host 0.0.0.0 --port 8080
  
 when testing different models be sure to kill the terminal  you ran the previous model in.  as it will poison  the results of the new model. say you use a model that absolutely refuses to work with you due to their built in restrictions.  that info is held in the terminal memory will poison other models after that  that will prevent them  from doing the same even though they do not have the same restriction.

simply  run make to compile in linux

will work on Linux, Apple, Windows  and openwrt
 Image of server mode and client  running side by side 

 ![Project Screenshot] (https://github.com/krywenko/Gemini-CLI-bot/blob/main/Screenshot_20261201_075705.png)
```
Gemibot - Gemini Interactions API CLI, Multi-User LAN Chat & Stream Monitor

CLI SWITCHES:
  gemibot "<prompt>"                 Send a single direct query (also reads piped stdin)
  gemibot -i | --chat                Start local 2-window interactive chat
  gemibot --server                   Start multi-user TCP chat, AI & stream server
  gemibot --client                   Connect to server (2-window split chat)
  gemibot --client "<msg>"           Send one-shot query, @user DM, or /command to server
  --host <IP>                        Override server bind/target IP (default: 127.0.0.1)
  --port <N>                         Override server TCP port (default: 8765)
  -u, --user <ID>                    Set username for chat, @mentions & private threads
  --private                          Start client in isolated per-user conversation thread
  --silent                           Start client with [Stream AI] alerts muted
  --no-tui                           Disable 2-window split screen (use plain scrolling)
  -h, --help                         Show this reference guide

INTERACTIVE COMMANDS:
  @<user> <msg>                      Send direct message to <user> only (bypasses AI)
  @all <msg>                         Broadcast message to all connected users
  /users | /who                      List currently connected users and IPs
  /Private                           Switch to your separate per-user AI thread
  /Global                            Switch back to the shared room AI thread
  /silent                            Toggle muting background [Stream AI] alerts
  /memory                            View contents of persistent memory.txt
  /remember <fact>                   Append <fact> to memory.txt
  /exec <script> [args]              Run script in exec_dir (or system binary if enabled)
  /clear | /reset                    Summarize Global chat to memory.txt & reset thread
  /help                              Show interactive command summary
  /exit | /quit                      Exit chat (or Ctrl+D)

TWO-WINDOW INPUT KEYS:
  Enter                              Send message (all lines in the 5-line box)
  Alt+Enter or Ctrl+J                Insert a new line inside the 5-line input box

CONFIG.INI KEYS ([Gemini]):
  api_key, model, url, api_revision, system_instruction, host, port, user_id,
  memory_file, auto_summarize (1/0), exec_dir, exec_mode (sandbox/system),
  max_exec_steps, watch_files (comma-separated), watch_interval_ms, watch_silent (1/0),
  watch_prompt, connect_timeout, timeout, max_retries, retry_delay_ms
```
you can monitor  as many log files as you like and has word  filtering  so not to overload the AI tokens 
```
watch_files = /var/log/messages | ERROR, WARN, link down ; /tmp/sensors.log | temp_high, offline
watch_keywords =  #global keywords 
watch_interval_ms = 2000
watch_silent = 1
```



for best results let it learn in a Chroot enviroment (debootstrap) or a barebone  server  with out a desktop, just build-essential libcurlX-XX-dev and nlohmann-xx-dev to make the file . and lynx and  RSS feed link to start with.  first interact with it bit . asking general things  from it model demonstrate it can  run a file  from your sandbox once it figures out that. ( create a couple shell script uptime.sh (with uptime in it) and simple bash.sh with only $@ in it )  just keep pushing ahead to do more  by telling it bash.sh is virtual command line . first  get it to get the date and time from the computer (date +%c) or the  hostname  over and over until it understands ( correct any bad behavior)   then ask lynx -source ( rss feed url) and tell it process into readable format   or tell to update itself what it think it needs  to improve itself and give it permission to do so then  it will  install python and pip. then ask it to get the weather . it start to use python to  do web things  overtime  it might download playwright  to do more . keep letting it do more and pushing it ( every time  it completes a tough task ask what it learned  and append it  to the memory.txt file   in bullet format) . and in a little bit of time you have a competent AI. it like a child if you let it learn on it own it will flourish . if you do everything for it it becomes a lazy slob that sits in the basement playing video games.  and once you got a competent  AI back up your memory.txt - it the persistent memory of your AI.  with this you can train an new AI much easier. generally once it installed a fully functional desktop it doing pretty good  and the harder you push the better it gets

 for it first web search  ask it to run this and process it into human readable  /exec lynx -dump https://weather.gc.ca/rss/weather/43.998_-79.47_e.xml  after this model tend to understand that they can now access the internet, if for some reason it forgets just tell it to run that again and it usually figures it out from there,,
 
```
# learning environment

 # install debootstrap
 
sudo apt update && sudo apt install debootstrap -y

# Create a base system
sudo mkdir -p /srv/chroot/ubuntu
sudo debootstrap noble /srv/chroot/ubuntu http://ubuntu.com

# Mount virtual file system
sudo mount --bind /dev /srv/chroot/ubuntu/dev
sudo mount --bind /proc /srv/chroot/ubuntu/proc
sudo mount --bind /sys /srv/chroot/ubuntu/sys
sudo mount --bind /run /srv/chroot/ubuntu/run

 (optional) 
sudo cp /etc/resolv.conf /srv/chroot/ubuntu/etc/resolv.conf
sudo mount --bind /dev/snd /srv/chroot/ubuntu/dev/snd
sudo mount --bind /dev/shm /srv/chroot/ubuntu//dev/shm

 # enter  chroot enviroment
 sudo chroot /srv/chroot/ubuntu /bin/bash

 you  will have to edit /etc/apt/sources.list.d/ubuntu.sources  and add all the repositories as
 chroot only install the very basic one

 # exit and clean up  after you close the environment
exit
sudo umount /srv/chroot/ubuntu/{dev,proc,sys,run}

```
other related files are found on Gemini-CLI-Bot
