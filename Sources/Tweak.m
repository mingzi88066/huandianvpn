// SPDX-License-Identifier: MIT
// Copyright (c) 2026 OwnGoal Studio
//
// TTHD VPN bypass: hides utun interfaces from getifaddrs() and strips the
// proxy keys from CFNetworkCopySystemProxySettings() inside the TTHD app
// (com.chinatower.towerEle) only, so its VPN/proxy detection sees neither.
// The BUIntelligNetConfig class is deliberately not hooked: its obfuscated
// implementation reads the same system sources these two hooks already clean.
//
// The build defines APELIN_PACKAGE_ID, APELIN_VERSION and APELIN_BUILD_ID as
// string literals on every compile.
#import <Foundation/Foundation.h>
#import <os/log.h>
#import <substrate.h>
#import <ifaddrs.h>
#import <CoreFoundation/CoreFoundation.h>
#import <CFNetwork/CFProxySupport.h>
#import <SystemConfiguration/SystemConfiguration.h>
#import <Network/Network.h>
#import <Network/NSURLSession+Network.h>
#import <dlfcn.h>

static os_log_t TweakLog(void) {
    static os_log_t log;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        log = os_log_create(APELIN_PACKAGE_ID, "tweak");
    });
    return log;
}

// MARK: - getifaddrs: drop every utun interface from the returned list

static int (*OriginalGetIfAddrs)(struct ifaddrs **outIfAddrs);

static int HookedGetIfAddrs(struct ifaddrs **outIfAddrs) {
    int result = OriginalGetIfAddrs(outIfAddrs);
    if (result != 0 || outIfAddrs == NULL || *outIfAddrs == NULL) {
        return result;
    }

    struct ifaddrs *head = *outIfAddrs;
    struct ifaddrs *previous = NULL;
    struct ifaddrs *current = head;
    int hidden = 0;

    while (current != NULL) {
        struct ifaddrs *next = current->ifa_next;
        const char *name = current->ifa_name;

        if (name != NULL && name[0] == 'u' && name[1] == 't' && name[2] == 'n'
            && name[3] == 'u' && name[4] == 'n') {
            // Unlink this node: the previous node takes its ifa_next. The
            // nodes live in the single allocation getifaddrs() made, and the
            // app frees the whole list with freeifaddrs(), so nothing is
            // freed here.
            if (previous == NULL) {
                head = next;
                *outIfAddrs = head;
            } else {
                previous->ifa_next = next;
            }
            hidden++;
        } else {
            previous = current;
        }
        current = next;
    }

    if (hidden > 0) {
        os_log(TweakLog(), "getifaddrs hid %{public}d utun entries from %{public}s", hidden, getprogname());
    }
    return result;
}

// MARK: - CFNetworkCopySystemProxySettings: report no proxy at all

static CFDictionaryRef (*OriginalCopySystemProxySettings)(void);

static void SetZeroNumber(CFMutableDictionaryRef dict, CFStringRef key) {
    int zero = 0;
    CFNumberRef number = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &zero);
    if (number != NULL) {
        CFDictionarySetValue(dict, key, number);
        CFRelease(number);
    }
}

static CFDictionaryRef HookedCopySystemProxySettings(void) {
    CFDictionaryRef original = OriginalCopySystemProxySettings();
    if (original == NULL) {
        return NULL;
    }

    CFMutableDictionaryRef cleaned = CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, original);
    CFRelease(original);
    if (cleaned == NULL) {
        return NULL;
    }

    // Enable flags first: the app checks these before it reads host or port.
    SetZeroNumber(cleaned, kCFNetworkProxiesHTTPEnable);
    // The HTTPS/SOCKS keys exist at run time but are marked unavailable on
    // iOS in the SDK headers, so they are spelled by name.
    SetZeroNumber(cleaned, CFSTR("HTTPSEnable"));
    SetZeroNumber(cleaned, CFSTR("SOCKSEnable"));
    SetZeroNumber(cleaned, kCFNetworkProxiesProxyAutoConfigEnable);

    // Host, port and PAC location go away entirely.
    CFDictionaryRemoveValue(cleaned, kCFNetworkProxiesHTTPProxy);
    CFDictionaryRemoveValue(cleaned, kCFNetworkProxiesHTTPPort);
    CFDictionaryRemoveValue(cleaned, CFSTR("HTTPSProxy"));
    CFDictionaryRemoveValue(cleaned, CFSTR("HTTPSPort"));
    CFDictionaryRemoveValue(cleaned, CFSTR("SOCKSProxy"));
    CFDictionaryRemoveValue(cleaned, CFSTR("SOCKSPort"));
    CFDictionaryRemoveValue(cleaned, kCFNetworkProxiesProxyAutoConfigURLString);
    CFDictionaryRemoveValue(cleaned, kCFNetworkProxiesProxyAutoConfigJavaScript);

    // The app also compares kCFProxyTypeKey against kCFProxyTypeHTTP /
    // HTTPS / SOCKS. Any nested proxy dictionary left in the system settings
    // (iOS keeps per-service dicts) gets its type forced to None and its
    // host, port and PAC entries taken out.
    CFIndex count = CFDictionaryGetCount(cleaned);
    if (count > 0) {
        const void **keys = malloc((size_t)count * sizeof(void *));
        const void **values = malloc((size_t)count * sizeof(void *));
        if (keys != NULL && values != NULL) {
            CFDictionaryGetKeysAndValues(cleaned, keys, values);
            for (CFIndex i = 0; i < count; i++) {
                CFTypeRef value = values[i];
                if (CFGetTypeID(value) == CFDictionaryGetTypeID()) {
                    CFMutableDictionaryRef entry = CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, (CFDictionaryRef)value);
                    CFStringRef type = CFDictionaryGetValue(entry, kCFProxyTypeKey);
                    if (type != NULL && !CFEqual(type, kCFProxyTypeNone)) {
                        CFDictionarySetValue(entry, kCFProxyTypeKey, kCFProxyTypeNone);
                    }
                    CFDictionaryRemoveValue(entry, kCFProxyHostNameKey);
                    CFDictionaryRemoveValue(entry, kCFProxyPortNumberKey);
                    CFDictionaryRemoveValue(entry, kCFProxyAutoConfigurationURLKey);
                    CFDictionaryRemoveValue(entry, kCFProxyAutoConfigurationJavaScriptKey);
                    CFDictionarySetValue(cleaned, keys[i], entry);
                    CFRelease(entry);
                }
            }
        }
        free(keys);
        free(values);
    }

    static dispatch_once_t once;
    dispatch_once(&once, ^{
        os_log(TweakLog(), "CFNetworkCopySystemProxySettings sanitized (no proxy keys)");
    });
    return cleaned;
}

// MARK: - SCDynamicStoreCopyProxies / …WithOptions: what libinfo reads

static CFDictionaryRef (*OriginalSCCopyProxies)(SCDynamicStoreRef store);
static CFDictionaryRef (*OriginalSCCopyProxiesWithOptions)(SCDynamicStoreRef store, void *options);

// The kSCPropNetProxies* constants are marked unavailable on iOS in the SDK
// headers, so their key strings are spelled here (values from
// SCSchemaDefinitions.h).
static CFStringRef SCProxyKeys[] = {
    CFSTR("HTTPEnable"), CFSTR("HTTPProxy"), CFSTR("HTTPPort"),
    CFSTR("HTTPSEnable"), CFSTR("HTTPSProxy"), CFSTR("HTTPSPort"),
    CFSTR("SOCKSEnable"), CFSTR("SOCKSProxy"), CFSTR("SOCKSPort"),
    CFSTR("ProxyAutoConfigEnable"), CFSTR("ProxyAutoConfigURLString"),
    CFSTR("ProxyAutoConfigJavaScript"), CFSTR("ProxyAutoDiscoveryEnable"),
    CFSTR("RTSPEnable"), CFSTR("RTSPProxy"), CFSTR("RTSPPort"),
    CFSTR("GopherEnable"), CFSTR("GopherProxy"), CFSTR("GopherPort"),
    CFSTR("FTPEnable"), CFSTR("FTPProxy"), CFSTR("FTPPort"),
};

static CFDictionaryRef SanitizedProxyDictionary(CFDictionaryRef original) {
    CFMutableDictionaryRef cleaned = CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, original);
    CFRelease(original);
    if (cleaned == NULL) {
        return NULL;
    }

    // Every proxy *Enable flag goes to 0; every host, port and PAC entry is
    // removed. FTPPassive, ExceptionsList and ExcludeSimpleHostnames stay.
    for (size_t i = 0; i < sizeof(SCProxyKeys) / sizeof(SCProxyKeys[0]); i++) {
        CFStringRef key = SCProxyKeys[i];
        CFTypeRef value = CFDictionaryGetValue(cleaned, key);
        if (value == NULL) {
            continue;
        }
        if (CFStringHasSuffix(key, CFSTR("Enable"))) {
            SetZeroNumber(cleaned, key);
        } else {
            CFDictionaryRemoveValue(cleaned, key);
        }
    }

    static dispatch_once_t once;
    dispatch_once(&once, ^{
        CFIndex count = CFDictionaryGetCount(cleaned);
        const void **keys = malloc((size_t)(count > 0 ? count : 1) * sizeof(void *));
        if (keys == NULL) {
            return;
        }
        CFDictionaryGetKeysAndValues(cleaned, keys, NULL);
        NSMutableArray<NSString *> *names = [NSMutableArray arrayWithCapacity:(NSUInteger)count];
        for (CFIndex i = 0; i < count; i++) {
            [names addObject:(__bridge NSString *)keys[i]];
        }
        free(keys);
        os_log(TweakLog(), "SCDynamicStoreCopyProxies* sanitized; %{public}d keys kept: %{public}@", (int)count, [names componentsJoinedByString:@","]);
    });
    return cleaned;
}

static CFDictionaryRef HookedSCCopyProxies(SCDynamicStoreRef store) {
    CFDictionaryRef original = OriginalSCCopyProxies(store);
    if (original == NULL) {
        return NULL;
    }
    return SanitizedProxyDictionary(original);
}

static CFDictionaryRef HookedSCCopyProxiesWithOptions(SCDynamicStoreRef store, void *options) {
    CFDictionaryRef original = OriginalSCCopyProxiesWithOptions(store, options);
    if (original == NULL) {
        return NULL;
    }
    return SanitizedProxyDictionary(original);
}

// MARK: - NSURLSessionConfiguration: no proxy on any session the app makes

static id (*OriginalDefaultSessionConfiguration)(id self, SEL _cmd);
static id (*OriginalEphemeralSessionConfiguration)(id self, SEL _cmd);

static id StripProxyFromConfiguration(id config) {
    if (@available(iOS 17.0, *)) {
        // proxyConfigurations is the iOS 17+ per-proxy list; an empty array
        // means no proxies. nil would mean "follow the system".
        ((NSURLSessionConfiguration *)config).proxyConfigurations = @[];
    }
    // An empty (not nil) dictionary means "no proxy" to CFNetwork.
    ((NSURLSessionConfiguration *)config).connectionProxyDictionary = @{};
    os_log(TweakLog(), "NSURLSessionConfiguration stripped of proxies");
    return config;
}

static id HookedDefaultSessionConfiguration(id self, SEL _cmd) {
    id config = OriginalDefaultSessionConfiguration(self, _cmd);
    return config != nil ? StripProxyFromConfiguration(config) : nil;
}

static id HookedEphemeralSessionConfiguration(id self, SEL _cmd) {
    id config = OriginalEphemeralSessionConfiguration(self, _cmd);
    return config != nil ? StripProxyFromConfiguration(config) : nil;
}

__attribute__((constructor)) static void TweakInitialize(void) {
    // Apelin's confirm_loaded looks for this exact marker and build id under
    // the package id's subsystem. Keep the line, and keep it public.
    os_log(TweakLog(), "ApelinLoaded %{public}s in %{public}s", APELIN_BUILD_ID, getprogname());

    MSHookFunction((void *)getifaddrs, (void *)HookedGetIfAddrs, (void **)&OriginalGetIfAddrs);
    MSHookFunction((void *)CFNetworkCopySystemProxySettings,
                   (void *)HookedCopySystemProxySettings,
                   (void **)&OriginalCopySystemProxySettings);
    // SCDynamicStoreCopyProxiesDictionary is macOS-only in the headers; on
    // iOS the network stack uses SCDynamicStoreCopyProxies and
    // SCDynamicStoreCopyProxiesWithOptions (same dictionary,
    // kSCPropNetProxies* keys). Their headers mark them unavailable on iOS,
    // so the symbols are resolved with dlsym; SystemConfiguration is linked
    // and loaded, and a miss only skips those hooks.
    void *scProxies = dlsym(RTLD_DEFAULT, "SCDynamicStoreCopyProxies");
    if (scProxies != NULL) {
        MSHookFunction(scProxies,
                       (void *)HookedSCCopyProxies,
                       (void **)&OriginalSCCopyProxies);
    } else {
        os_log_error(TweakLog(), "SCDynamicStoreCopyProxies not found; SC hook skipped");
    }
    void *scProxiesWithOptions = dlsym(RTLD_DEFAULT, "SCDynamicStoreCopyProxiesWithOptions");
    if (scProxiesWithOptions != NULL) {
        MSHookFunction(scProxiesWithOptions,
                       (void *)HookedSCCopyProxiesWithOptions,
                       (void **)&OriginalSCCopyProxiesWithOptions);
    } else {
        os_log_error(TweakLog(), "SCDynamicStoreCopyProxiesWithOptions not found; SC hook skipped");
    }

    // Belt and braces: every session configuration the app makes gets an
    // empty proxy list, so its QUIC requests go direct even if the network
    // stack reads its proxy dictionary from configd over XPC (which no
    // in-process hook can reach).
    Class sessionConfigurationClass = objc_getClass("NSURLSessionConfiguration");
    if (sessionConfigurationClass != Nil) {
        Class metaclass = object_getClass(sessionConfigurationClass);
        MSHookMessageEx(metaclass,
                        @selector(defaultSessionConfiguration),
                        (IMP)HookedDefaultSessionConfiguration,
                        (IMP *)&OriginalDefaultSessionConfiguration);
        MSHookMessageEx(metaclass,
                        @selector(ephemeralSessionConfiguration),
                        (IMP)HookedEphemeralSessionConfiguration,
                        (IMP *)&OriginalEphemeralSessionConfiguration);
    }
}
