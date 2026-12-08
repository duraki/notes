---
title: "Android Reverse Engineering"
---

### Android Apps (`*.apk`) Attacks

Some quick notes for enumerating and executing different attack vectors against the targeted Android app (APK) for offensive purposes.

**Android//APK: Attacking the `IPC` (Android Intents)**

An [Intent](https://developer.android.com/reference/android/content/Intent) is an object that facilitates communication between components of an Android application. It is commonly used to **start activities**, **start services**, or **deliver broadcasts to a receiver**.

An Intent can encapsulate [several types of information](https://developer.android.com/guide/components/intents-filters#Building):

* **Component name:** The name of the component to start (optional).
* **Action:** Specifies the general action to be performed (e.g., view, send, or edit).
* **Category:** Provides additional information about the action, helping Android determine the appropriate component to handle it.
* **Type:** Defines the MIME type of the data being handled (e.g., “image/png”, “text/plain”).
* **Data:** Refers to the actual data the Intent operates on, often represented as a URI.
* **Extras:** Key-value pairs that carry additional information required to accomplish the requested action.
* **Flags:** Provide additional instructions on how the component should be launched (e.g., start in a new task or clear existing activities).

Intents can be either of these types:

- **Explicit Intent**
- **Implicit Intent**

**Overview:** _Explicit Intents_

An explicit intent is type of intent when you specify the exact component of the intent and its action. Use case of an explicit intent is various, it can be used for **starting a specific activity**, or managing (`start/stop`) a specific **service** within the APK or the AndroidOS.

Programatically, it can be observed in example Java code below:

```java
Intent intent = new Intent();
intent.setComponent(new ComponentName(
        "io.hextree.attacksurface",
        "io.hextree.attacksurface.activities.Flag2Activity"
));
intent.setAction("io.hextree.action.GIVE_FLAG");
startActivity(intent);
```

In above sample code excerpt, a component was given to a initialized `Intent` object, while the action was hardcoded, specifying the exact intent functionality and the component providing it.

**Overview:** _Implicit Intents_

Implicit intent are all forms of _`explicit`_ intents without a specified component, relying the functionality and the action of the intent to be executed natively by the AndroidOS - for example, to open a web page, send an email, take a photo, and similar.

A simple intent of implicit type is shown in Java excerpt code below, which is used to open mobile integrated camera ready to take image.

```java
Intent intent = new Intent();
intent.setAction("android.media.action.IMAGE_CAPTURE");
startActivity(intent);
```

Using implicit intent types provides a way to ask Android to perform an action, without specifying exact application or component to do it. For example, an implicit intent that opens an URL would open a Google Chrome on AndroidOS, or similar default browser configured by the user on the phone.

One caveat when using _implicit intents_ is that an `Intent Filter` can be used - which provides a way to declare which type of intents an `Activity`, `Service`, or `BroadcastReceiver` it can respond to. The intent filters are placed inside the  `AndroidManifest.xml` file bundled in the final APK.

A Java-based source code example of the `Intent Filter` used programatically is shown below:

```java
<activity ... >
    <intent-filter>
        <action android:name="android.media.action.IMAGE_CAPTURE"/>
        <category android:name="android.intent.category.DEFAULT"/>
    </intent-filter>
</activity>
```

Vulnerabilities that can arise due to improper intents are:

* Intent Redirect
* Activity Interception
* Implicit Intents Hijacking
* Abusing Intents with Data URI
* Multiple Intents Chaining
* Innested Intents Abuse

Reference to [example attack vectors](https://offsecnotes.frankheat.io/Android/Application%20security/IPC/intent%20attack%20surface.html#examples) for more details on how to approach testing of the Android (APK) Intent-related attacks. A different chained vector of intent attack vector is called [Pending Intents](https://offsecnotes.frankheat.io/Android/Application%20security/IPC/pending%20intents.html) which can be abused via two separated Android apps, allowing you to share data from a mutable pending intents.

See also:

- [Android AppSec - IPC (Intents)](https://offsecnotes.frankheat.io/Android/Application%20security/IPC/intent%20attack%20surface.html) ~ by _`@frankheat`_
- [Android AppSec - IPC (Pending Intents)](https://offsecnotes.frankheat.io/Android/Application%20security/IPC/pending%20intents.html) ~ by _`@frankheat`_

**Android//APK: Attacking the `IPC` (Deep Links)**

Deep links bridge websites and mobile apps by allowing a webpage or link to launch a specific app screen. An app signals that it handles deep links by declaring an activity with an `intent-filter` that includes the `BROWSABLE` category; this means the activity can be started from a web browser.

Deep links are important from a security perspective because they expand the attack surface from app-to-app communication to the broader web. If a user clicks a malicious link, it can trigger the target activity. Although the amount of data that can be passed via a deep link is generally smaller than with direct app-to-app IPC, any vulnerability exposed through a deep link is often more serious because it can be exploited remotely via the web.

See also:

- [Android AppSec - IPC (Deep Links)](https://offsecnotes.frankheat.io/Android/Application%20security/IPC/deep%20links.html) ~ by _`@frankheat`_
- [Android AppSec - IPC (Deep Links Misconfiguration)](https://offsecnotes.frankheat.io/Android/Application%20security/deep%20link%20misconfiguration.html) ~ by _`@frankheat`_

**Android//APK: Attacking the `IPC` (Broadcast Receiver)**

> Note: this section requires a full understanding of `Intent`-related attacks described above in this note.

A [Broadcast Receiver](https://developer.android.com/develop/background-work/background-tasks/broadcasts) is a core component that allows your app to listen for system-wide broadcast announcements (called broadcast intents) or broadcasts sent by other applications or even your own application.

Apps can register to receive specific broadcasts. When a broadcast is sent, the system automatically routes broadcasts to apps that have subscribed to receive that particular type of broadcast.

Basically, broadcasts can be used as a messaging system across apps and outside of the normal user flow.

Broadcast Receivers don’t display a user interface. Instead, they respond to broadcasted events by performing some logic. For example: starting a service, showing a notification, logging data, etc.

Vulnerabilities that can arise due to **Broadcast Receivers** are:

* Broadcast Redirect
* Intercept Implicit Intents
* Response Result Controlling

See also:

- [Android AppSec - IPC (Broadcast Receiver)](https://offsecnotes.frankheat.io/Android/Application%20security/IPC/broadcast%20receivers.html) ~ by _`@frankheat`_

**Android//APK: Attaacking the `IPC` (Content Providers)**

A [Content Provider](https://developer.android.com/reference/android/content/ContentProvider) is one of the four fundamental components of an Android application (along with Activities, Services, and Broadcast Receivers).

By default, Android uses a concept called “Application Sandboxing”. This means App A cannot access App B’s database or files directly. However, sometimes you want to share data. For example WhatsApp needs to access your phone’s Contacts.

The **Content Provider** is the standard interface that connects data in one process with code running in another process.

Vulnerabilities that can arise due to **Content Providers** are:

* SQL Injection
* Accessing non-exported provider
* Hijacking Content Provider access with `Intent` reflection
* Consuming Content Providers for other attack vectors

See also:

- [Android AppSec - IPC (Content Providers)](https://offsecnotes.frankheat.io/Android/Application%20security/IPC/content%20providers.html) ~ by _`@frankheat`_

**Other Android apps. attacks**

See content and notes provided by _`@frankheat`_ for more resources and other AndroidOS and its ABI related attacks when targeting Android apps:

* [Android AppSec - IPC (FileProvider)](https://offsecnotes.frankheat.io/Android/Application%20security/IPC/file%20provider.html)
    * Access Sensitive Files
    * Insecure `root-path` FileProvider config
    * Abusing `Write` Access
    * Other vulnerabilities in consuming FileProvider
* [Android AppSec - IPC (Notifications)](https://offsecnotes.frankheat.io/Android/Application%20security/User-visible%20attack%20surfaces/notification.html)
    * Unprotected Component Exposure
    * Runtime Notification Hijacking
* [Android AppSec - IPC (Insecure Data Storage)](https://offsecnotes.frankheat.io/Android/Application%20security/insecure%20data%20storage.html)
* [Android AppSec - IPC (Services)](https://offsecnotes.frankheat.io/Android/Application%20security/IPC/services.html)
* [Android AppSec - Instrumentation - Java](https://offsecnotes.frankheat.io/Android/Dynamic%20instrumentation%20with%20Frida/working%20with%20java%20code.html)
* [Android AppSec - Instrumentation - Native](https://offsecnotes.frankheat.io/Android/Dynamic%20instrumentation%20with%20Frida/working%20with%20native%20code.html)


{{< details "Backlinks & References" >}}
General APK analysis are described in multiple notes and their relevant contents. Some other resoruces are available online: [`apk` analysis introduction](https://offsecnotes.frankheat.io/Android/Analysis%20and%20reversing/apk%20analysis.html), [network interception](https://offsecnotes.frankheat.io/Android/Analysis%20and%20reversing/network%20interception.html), [filesys monitoring](https://offsecnotes.frankheat.io/Android/Analysis%20and%20reversing/fsmon.html), [app debugging](https://offsecnotes.frankheat.io/Android/Analysis%20and%20reversing/debug%20application%20code.html), [native lib analysis](https://offsecnotes.frankheat.io/Android/Analysis%20and%20reversing/analyze%20native%20libraries.html), [binary protection bypasses](https://offsecnotes.frankheat.io/Android/Analysis%20and%20reversing/bypass%20binary%20protections.html), [frameworks](https://offsecnotes.frankheat.io/Android/Analysis%20and%20reversing/framework.html) among others.
{{< /details >}}

### Android Shell Commands

**Activities**

Launch an activity with parameter:

```
adb shell am start -a android.intent.action.DIAL -d "tel:*%00000%00"
```

Launch an activity from specific application / package:

```
adb shell am start-activity com.example.appname/com.example.appname.MainActivity
```

Launch an activity and wait for debugger to attach:

```
adb shell am start -D -S -n com.example.appname/MainActivity
```

Launch Home:

```
adb shell am start -a android.intent.action.MAIN -c android.intent.category.HOME
```

Launch specific intent:

```
adb shell am start -a android.intent.action.VIEW -d "dsec://open"
```

**Applications & Packages**

List only third-party packages (ie. installed applications):

```
adb shell pm list packages -3
```

**Process and FileSystem**

List all processes:

```
adb shell ps-A
```

Kill a process or application:

```
adb shell pm disable AppName    # rooted devices only, this kills the app
adb shell pm enable AppName     # rooted devices only, this re-enables the app
```

Retrieve several files:

```
adb shell 'ls sdcard/gps*.trace' | tr -d '\r' | xargs -n1 adb pull
```

**Logcat**

Filter the logs by tag:

```
adb logcat -s [TAGNNAME]
```

Filter the logs by priority (ie. *warning* and above):

```
adb logcat "*:W"
```

**SMS Commands**

Send an SMS from device:

```
adb emu sms send "1234" "hello and hi"  # adb emu sms send [PHONE] [MSG]
```

**General Commands**

Get the **AndroidID** of the device:

```
adb shell settings get secure android_id
```

Dump various system information:

```
adb shell dumpsys iphonesubinfo
adb shell dumpsys cpuinfo
adb shell dumpsys notifications
```

Get current window:

```
adb shell dumpsys window windows | grep 'mCurrentFocus'
```

Get various classes:

```
adb shell dumpsys package | grep -i [PACKAGE_NAME]
```

Get various Android Properties:

```
adb shell getprop ro.build.version.release  # Version of AndroidOS
adb shell getprop ro.build.version.sdk      # AndroidOS API Level
```

**Device Admin**

Launch Device Admin screen:

```
adb shell am start -s "com.android.settings/.Settings\$DeviceAdminSettingsActivity"
```

Remove device admin rights:

```
adb shell dpm remove-active-admin [PACKAGE_NAME]/deviceadminreceivername
    #       OR
adb shell pm disable-user [PACKAGE_NAME]
adb uninstall [PACKAGE_NAME]
```

Bypass `INSTALL_FAILED_VERIFICATION_FAILURE` error when installing APK:

```
adb shell settings put global verifier_verify_adb_installs 0
# ...
# adb install ExampleApp.apk
```

Enable Accessibility Services:

```
adb  shell settings put secure enabled_accessibility_services com.example.AppName/com.example.AppName.MyAccessibilityService:com.example.AnotherApp/com.example.AnotherApp.MyAccessibilityService
```

**Redirections**

```
adb forward --remove-all
adb reverse --list
```

**Boot/Writeable System**

Disable secure boot:

```
adb shell avbctl disable-verification
adb reboot
``` 

Mount `/system` as writeable:

```
adb root
adb remount
```

### Installing Frida on Android Device/Emu

To install the correct version of the Frida (ie. `frida-server` component) on the phone device or emulator, we need to know the processor version. Either plug the phone into PC, or start the Android emulator as described in [Running Android Apps on MacOS](/running-android-apps-on-macos).

Install Frida on your Host, for example using `pip` on GNU/Linux:

```
$ sudo apt install python3-pip
$ sudo pip install frida-tools
```

Check the version of Frida we have installed on our HostOS:

```
$ frida --version
# 16.4.2
```

Then use the following command to get the platform (architecture) version of the device/emulator:

```
$ adb shell getprop ro.product.cpu.abi
# arm64-v8a
```

Now we can download `frida-server` corresponding to our Frida version and the arhitecture we are targeting, like so:

```
$ open https://github.com/frida/frida/releases/tag/$(frida --version)
```

This will open the default Web Browser to location of the Frida GitHub Release page of the HostOS version. Since our Frida version is `16.4.2` on the HostOS, and the processor version of the device is `arm64-v8a`, we need to find it in the "Assets" of that version release. Therefore, we would download the following asset from Frida release:

* `frida-server-16.4.2-android-arm64.xz`

To download this file via Terminal, you can use the following:

```
$ wget https://github.com/frida/frida/releases/download/16.4.2/frida-server-16.4.2-android-arm64.xz
$ xz -d frida-server-16.4.2-android-arm64.xz
```

Lastly, push the extracted binary to the device using the `adb` to the directory: `/data/local/tmp` or similar:

```
$ adb push frida-server-16.4.2-android-arm64 /data/local/tmp
# frida-server-16.4.2-android-arm64: 1 file pushed, 0 skipped. 205.0 MB/s (56466808 bytes in 0.263s)
```

Finally, we need to start `frida-server` on the device using the following:

```
$ adb shell
$ su
$ chmod +x /data/local/tmp/frida-server-16.4.2-android-arm64
$ /data/local/tmp/frida-server-16.4.2-android-arm64 &
```

Thats it, the `frida-server` should now be running on your rooted and emulated device. To test it, try the following from your HostOS:

```
$ adb devices
# List of devices attached
# 127.0.0.1:26624	device

$ frida-ps -D 127.0.0.1:26624 -a
PID   Name               Identifier
----  -----------------  -----------------------
4103  Browser            com.android.browser
4745  Files              com.android.documentsui
4339  Settings           com.android.settings
xxxx  ...                ...
```

### Decompilation & Debugging

Use the [JADX](https://github.com/skylot/jadx) and Laurie's [JADXecute](https://github.com/LaurieWired/JADXecute) plugin that enhances JADX by adding **Dynamic Code Execution** abilities. The JADXecute allows you to dynamically run Java code or modify/investigate components of the `jadx-gui` output.

### Burp Proxy Setup

If using **Android 7** or above, you need to export Burp CA Certificate from `Proxy → Options`, and selecting `Import/Export CA certificate`. Android wants the certificate to be in **PEM format**. The filename has to be equal to the `subject_hash_old` value appended with `.0`.

**Note** - if you are using OpenSSL < 1.0, you need to use `subject_hash` instead of `subject_hash_old`. 

Using `openssl` is recommended way to convert DER to PEM format. Dump the `subject_hash_old` and rename the file as explained above.

```
$ openssl x509 -inform DER -in cacert.der -out cacert.pem
$ openssl x509 -inform PEM -subject_hash_old -in cacert.pem |head -1
$ mv cacert.pem <hash>.0
```

Push the certificate onto Android device by using `adb` or `ssh`:

```
# => move cert to the device
$ adb push <hash>.0 /data/local/tmp

# => on android device:
$ adb shell
% su
% mount -o rw,remount /system 
% mv /data/local/tmp/<hash>.0 /system/etc/security/cacerts/
% chown root:root /system/etc/security/cacerts/<hash>.0
% chmod 644 /system/etc/security/cacerts/<hash>.0
% reboot
```

### Using Logcat on Android

To use built-in `logcat`, append the following:

```
$ adb shell 'logcat --pid=$(pidof -s x.xxx.xxx.xxxxx.xx)'
```

We can use a simple oneliner to specify `logcat` application PID:

```
$ adb shell list packages | grep "<app_name>"               # => com.example.appname
$ adb logcat --pid=$(adb shell pidof -s <app_bundle_id>)    # => where <app_bundle_id> is com.example.appname
```

To output logged lines in color via `logcat`, use the following command:

```
$ adb logcat --pid=$(adb shell pidof -s com.example.appname) dalvikvm DEBUG -v color
```

Read more on `logcat` on [official documentation](https://developer.android.com/tools/logcat) and relevant pages.

Alternatively, use [lnav](https://lnav.org), which is a logfile navigator/viewer, installable on MacOS using:

```
$ brew install lnav
```

Once installed, prepare `logcat` file description for it using the following command:

```
$ mkdir -p ~/.lnav/formats/installed/
$ wget "https://github.com/phoenixuprising/lnav-android-scheme/raw/refs/heads/main/android-logcat.json" -O $HOME/.lnav/formats/installed/android-logcat.json
```

Then use `lnav` combined with `adb logcat` command to provide application logs:

```
$ lnav -e "adb logcat --pid=$(adb shell pidof -s com.example.appname)"
```

Read more on `lnav` on [official documentation](https://docs.lnav.org/en/latest/intro.html) and relevant pages, as well as [official website](https://lnav.org).

Other solutions: [pidcat](https://github.com/JakeWharton/pidcat)

### Analyze and Find Stored App. Information

To find a specific string or key in the application's data, use:

```
$ adb shell
$ find /data/app -type f -exec grep --color -Hsiran "<FIND_THIS_STRING>" {} \;
```

To show all files stored on the device by the application use:

```
$ adb shell
$ find /storage/ -maxdepth 7 -exec ls -dl \{\} \;                   # search in /storage/ path
$ find /storage/sdcard0/Android/ -maxdepth 7 -exec ls -dl \{\} \;   # search in /storage/sdcard0/Android/ path
```

### Using the ADB tools

Reference to [Android Developer's CLI](https://developer.android.com/studio/command-line/adb?hl=es-419) documentation for more in-depth details.

```
$ adb connect [IP]:[PORT]/ID                    # connect to server
$ adb devices                                   # list devices
$ adb shell                                     # enter into device tty shell
$ adb push                                      # transfer file from local system to android device
$ adb install                                   # install apk on device
$ adb shell pm list packages                    # list all installed packages
$ adb shell pm path com.example.package.name    # show installation path of the given package
$ adb shell settings get secure android_id      # get the devices Android ID
$ adb shell sqlite3 /data/data/com.android.providers.settings/databases/settings.db "select value from secure where name = 'android_id'" # get the devices Android ID via database
```

### Toolset

* [jnitrace](https://github.com/ChiChou/vscode-frida) - trace JNI API in Android apps
* [ldpreloadhook](https://github.com/poliva/ldpreloadhook) - `open/close/ioctl/read/write/free` symbol hooker
* [dexinfo](https://github.com/poliva/dexinfo) - android dex file parser
* [dexterity](https://github.com/rchiossi/dexterity) - analyse and manipulate android dex files
* [apk-medit](https://github.com/aktsk/apk-medit) - memory search and patch tool for non-rooted android devices 
* [ApkUrlGrep](https://github.com/ndelphit/apkurlgrep) - extract endpoints from APK files 
* [dexcalibur](https://github.com/FrenchYeti/dexcalibur) - frida powered android RE tool
* [fridroid-unpacker](https://github.com/enovella/fridroid-unpacker) - defeat Java packers via Frida instrumentation

**Android Modules**

If you look for rooted Android modules, there are few of them that can save your time:

* [MagiskTrustUserCert](https://github.com/NVISOsecurity/MagiskTrustUserCerts) - This Magisk module allows adding System CA on modern version of Androids (*where it's not allowed*)
* [WebViewDebugHook](https://github.com/feix760/WebViewDebugHook) - This LSposed hook mod allows to look WebView of any app *from the inside*
* [XIntent](https://github.com/2Y2s1mple/xintent) - This mod allows us to see how the system works with intents exchanged between apps and components

**References**

* [Android Nougat and Burp Proxy Configuration](https://blog.ropnop.com/configuring-burp-suite-with-android-nougat/)
* [Install custom CA on Android](https://awakened1712.github.io/hacking/hacking-install-ca-android/)
* [Generic Android Deobfuscator](https://github.com/CalebFenton/simplify#generic-android-deobfuscator)
* [Injecting Frida via Lief](https://lief-project.github.io/doc/stable/tutorials/09_frida_lief.html)
* [Frida on non-rooted device](https://jlajara.gitlab.io/mobile/2019/05/18/Frida-non-rooted.html)
* [InjectFridaGadget tool](https://github.com/darvincisec/InjectFridaGadget)
* [Proxying Android App traffic](https://blog.nviso.eu/2020/11/19/proxying-android-app-traffic-common-issues-checklist/)
* [Awesome Android Security](https://github.com/ashishb/android-security-awesome)
* [Android Application Reversing 101](https://www.evilsocket.net/2017/04/27/Android-Applications-Reversing-101/)
* https://b4y.dev/posts/android-extract-backup/