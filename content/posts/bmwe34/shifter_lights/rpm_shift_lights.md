---
title: "RPM Shift LED"
url: /bmw/shifter/led
---

A Macchina M2 based MPG display with LED is available for older _pre-[CAN](/can-fd)_ vehicles, that uses ISO9141 (K-Line) based communication interface. The Arduino source code for this project is available on [GitHub](https://gist.github.com/rocketjosh/1a2a3ed7f7c7c160d8ae84248f07e61a).

The RPM tachometer gauge is using an [PWM](https://www.youtube.com/watch?v=oKD75hhChBU) signal alongside the Analog DC converter to display the RPM value in the real-time. Detailed information can be found on [Instructables](https://www.instructables.com/Arduino-RC-Circuit-PWM-to-analog-DC/).

The RPM coil signal can be noisy, and an MCU can be used to filter out the noise and improve the signal quality of the presumably PWM. This is called an _RPM Signal Filter_ and is described on [this hackaday.io](https://hackaday.io/project/23144-rpm-signal-filter) project.

Arduino controlled tachometer for various RPM readings/counters is shown on the [Youtube Video](https://www.youtube.com/watch?v=u2uJMJWsfsg) posted by _InterlinkKnight_. Also, if hall effect sensor is used to read the RPM signal (as described in [forum.arduino.cc](https://forum.arduino.cc/t/rpm-sensor/510062#msg3620116)), it can provide a more accurate and reliable reading, and works well with Arduino Uno, as described in [this video](https://www.youtube.com/watch?v=pIflB4FQpNE), or in this [instructible post](https://www.instructables.com/Measure-RPM-DIY-Portable-Digital-Tachometer/).

The automotive gauges are using stepper motor to drive the needle sweeps and show the RPM value in real-time. Typically, it is using an [`x27.168` stepper motor](https://www.adafruit.com/product/2424) to drive the stepper motor controller. Equivalent IC is the [`SwitecX25` stepper motor](https://guy.carpenter.id.au/gaugette/2017/04/29/switecx25-quad-driver-tests/) integrated circuit that can be used for driving stepper motors and needles in the automotive gauges.

## Shifter Gear Position Indicator

* [Perfect M5 Gear Knob Shifter LED Display w/ Arduino](https://www.youtube.com/watch?v=pbqgrv5YSf0), [GitHub](https://github.com/upiir/arduino_gear_indicator)
* [Arduino Gear Indicator on 6 speed mechanical shifter](https://www.youtube.com/watch?v=QixtxaAda18), [GitHub](https://github.com/upiir/arduino_gear_indicator)
* [Arduino Manual Transmission Gear Indicator](https://www.youtube.com/watch?v=Mr2EQBJ17Ps), [Code](https://www.lancerregister.com/threads/arduino-gear-indicator.513766/)
* [Fully mechanical gear shift indicator using microswitches (Non-Arduino)](https://www.youtube.com/watch?v=jMKIN_W3FYQ)

## RPM Shift LED

* [Arduino Car Tachometer with LED](https://github.com/deepsyx/arduino-tachometer/)
* [Using Arduino to Display Engine RPM](https://www.instructables.com/Use-Arduino-to-Display-Engine-RPM/)
* [NeedForSpeed Styled Shiftlight with Buzzer](https://www.instructables.com/NeedForSpeed-style-shiftlight-for-your-car/)
* [BMW E30 Shift Light DIY](https://www.instructables.com/BMW-E30s-Shift-Light/)
* [BMW E30 Arduino SI Shift Light](https://github.com/robbyenglish/BMW-E30-Arduino-SI-shift-light/)
* [RaceCapture App. w/ ShiftX3 Support](https://www.autosportlabs.com/racecapture-app-1-14-6-and-firmware-2-15-1-now-available-shiftx3-support-rules-based-dashboard-alerts-pit-to-car-messaging-enhanced-scripting-and-more/)
* [github/ShiftX2](https://github.com/autosportlabs/ShiftX2) firmware for ShiftX2 CAN Bus controlled RPM shift light
* [github/OBD2CAN](https://github.com/autosportlabs/OBD2CAN) allows pre-CAN OBDII enabled MCUs to emulate a CAN-OBDII interface
* [github/mako](https://github.com/bendrick92/Mako) is an Arduino-based vehicle performance monitor system
* Reddit: [Making a gear shift light over RPM data readings](https://www.reddit.com/r/arduino/comments/1g9id80/trying_to_make_a_gear_shift_light_need_help/?new_reddit=false)
* [Arduino Car Tachometer Simulator](https://www.hackster.io/tylerpeppy/arduino-car-tachometer-simulator-no-simhub-9edc2c)
