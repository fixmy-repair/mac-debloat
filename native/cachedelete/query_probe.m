#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>
#include <sys/sysctl.h>
#include <unistd.h>
#include <string.h>

typedef CFTypeRef (*Query)(CFDictionaryRef);
int main(int argc, const char **argv) {
    @autoreleasepool {
        if (getuid() == 0 || geteuid() == 0 || argc != 3 ||
            (strcmp(argv[1], "all") && strcmp(argv[1], "mobileasset"))) return 1;
        if (strlen(argv[2]) != 1 || argv[2][0] < '1' || argv[2][0] > '4') return 1;
        int urgency = argv[2][0] - '0';
        char build[128] = {0};
        size_t size = sizeof build;
        if (sysctlbyname("kern.osversion", build, &size, NULL, 0) ||
            !size || size > sizeof build || build[size-1] || strcmp(build, "26B118")) return 2;
        void *handle = dlopen("/System/Library/PrivateFrameworks/CacheDelete.framework/CacheDelete", RTLD_LOCAL | RTLD_NOW);
        if (!handle) return 2;
        Query query = (Query)dlsym(handle, "CacheDeleteCopyItemizedPurgeableSpaceWithInfo");
        if (!query) return 2;
        NSString *service = @"com.apple.mobileassetd.cache-delete";
        BOOL filtered = !strcmp(argv[1], "mobileasset");
        NSMutableDictionary *request = [@{@"CACHE_DELETE_VOLUME": @"/System/Volumes/Data",
            @"CACHE_DELETE_URGENCY_LIMIT": @(urgency), @"CACHE_DELETE_NO_CACHE": @YES} mutableCopy];
        if (filtered) request[@"CACHE_DELETE_SERVICES"] = @[service];
        // Experimental ABI from pinned upstream source, not independently verified.
        CFTypeRef raw = query((__bridge CFDictionaryRef)request);
        if (!raw) return 2;
        id response = CFBridgingRelease(raw);
        if (![response isKindOfClass:[NSDictionary class]]) return 2;
        NSDictionary *dictionary = response;
        if (![dictionary[@"CACHE_DELETE_VOLUME"] isEqual:@"/System/Volumes/Data"] ||
            dictionary[@"CACHE_DELETE_ERROR"] || dictionary.count > 4096) return 2;
        NSMutableDictionary *services = [NSMutableDictionary dictionary];
        for (id key in dictionary) {
            if (![key isKindOfClass:[NSString class]]) return 2;
            if ([key hasPrefix:@"CACHE_DELETE_"]) continue;
            id value = dictionary[key];
            if (![value isKindOfClass:[NSNumber class]] ||
                CFGetTypeID((__bridge CFTypeRef)value) == CFBooleanGetTypeID() ||
                CFNumberIsFloatType((__bridge CFNumberRef)value) ||
                [value compare:@0] == NSOrderedAscending) return 2;
            services[key] = value;
        }
        BOOL honored = filtered && services.count == 1 && services[service] != nil;
        NSDictionary *report = @{@"schemaVersion": @1, @"build": @"26B118",
            @"scope": filtered ? @"mobileasset" : @"all", @"urgency": @(urgency),
            @"purgeableBytesByService": services, @"filterHonored": @(honored),
            @"abiVerified": @NO, @"executionAuthorized": @NO};
        NSData *json = [NSJSONSerialization dataWithJSONObject:report options:NSJSONWritingSortedKeys error:NULL];
        if (!json) return 2;
        fwrite(json.bytes, 1, json.length, stdout);
        fputc('\n', stdout);
        return services.count && (!filtered || honored) ? 0 : 2;
    }
}
