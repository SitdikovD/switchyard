@echo off
rem Runs the Switchyard self-test with administrator rights. The report is saved to the desktop.
powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile -ExecutionPolicy Bypass -File \"%~dp0Switchyard-Test.ps1\"'"
