#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#include <dlfcn.h>
#include <sys/sysctl.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

@interface NSObject (OwnerInventory)
+ (id)sharedManager;
- (id)subscriptionsForSubscriber:(NSString *)subscriber;
- (id)subscribedUsagesForAssetSet:(NSString *)assetSet;
@end

static BOOL matches(Method m, const char *expected) {
    const char *actual = m ? method_getTypeEncoding(m) : NULL;
    return actual && strcmp(actual, expected) == 0;
}
static NSArray *decodeSubscriptions(id value, NSString **failure);
static NSDictionary *archiveEvidence(id value) {
    if (![value isKindOfClass:[NSArray class]]) return @{@"unsupported":@1};
    NSUInteger passed=0, failed=0, unsupported=0;
    for (id item in value) {
        @try {
            if (![[item class] conformsToProtocol:@protocol(NSSecureCoding)] ||
                ![[item class] supportsSecureCoding]) { unsupported++; continue; }
            NSError *error = nil;
            NSData *data = [NSKeyedArchiver archivedDataWithRootObject:item requiringSecureCoding:YES error:&error];
            if (!data || error || data.length > 1048576) { failed++; continue; }
            NSSet *classes = [NSSet setWithArray:@[[item class],[NSString class],[NSDictionary class],
                [NSArray class],[NSNumber class],[NSDate class],[NSNull class],[NSData class],[NSSet class]]];
            id restored = [NSKeyedUnarchiver unarchivedObjectOfClasses:classes fromData:data error:&error];
            if (!restored || error) { failed++; continue; }
            NSString *failure = nil;
            NSArray *before = decodeSubscriptions(@[item], &failure);
            NSArray *after = decodeSubscriptions(@[restored], &failure);
            if (before && after && [before isEqual:after]) passed++; else failed++;
        } @catch (NSException *exception) {
            (void)exception;
            failed++;
        }
    }
    return @{@"passed":@(passed),@"failed":@(failed),@"unsupported":@(unsupported)};
}
static NSArray *decodeSubscriptions(id value, NSString **failure) {
    if (![value isKindOfClass:[NSArray class]]) { *failure = @"not-array"; return nil; }
    Class cls = objc_lookUpClass("UAFAssetSetSubscription");
    if (!cls) { *failure = @"missing-class"; return nil; }
    NSMutableArray *out = [NSMutableArray array];
    for (id item in value) {
        if (object_getClass(item) != cls) { *failure = @"unexpected-subscription-class"; return nil; }
        NSMutableDictionary *record = [NSMutableDictionary dictionary];
        for (NSString *key in @[@"name",@"assetSets",@"usageAliases",@"expiration"]) {
            SEL sel = NSSelectorFromString(key);
            if (!matches(class_getInstanceMethod(cls,sel),"@16@0:8")) { *failure = [@"getter-encoding:" stringByAppendingString:key]; return nil; }
            id field = [item valueForKey:key];
            if ([key isEqual:@"expiration"]) {
                if (field && ![field isKindOfClass:[NSDate class]]) { *failure = @"expiration-type"; return nil; }
                record[key] = field ? @([field timeIntervalSinceReferenceDate]) : [NSNull null];
            } else {
                Class expected = [key isEqual:@"name"] ? [NSString class] : [NSDictionary class];
                if ((!field && [key isEqual:@"name"]) || (field && ![field isKindOfClass:expected])) { *failure = [@"field-type:" stringByAppendingString:key]; return nil; }
                record[key] = field ?: [NSNull null];
            }
        }
        [out addObject:record];
    }
    if (![NSJSONSerialization isValidJSONObject:out]) { *failure = @"non-json-configuration"; return nil; }
    return out;
}
static NSArray *subscriptionContracts(void) {
    Class cls = objc_lookUpClass("UAFAssetSetSubscription");
    if (!cls) return @[];
    NSMutableArray *out = [NSMutableArray array];
    unsigned int count = 0;
    objc_property_t *properties = class_copyPropertyList(cls, &count);
    for (unsigned int i=0; i<count; i++) {
        const char *name = property_getName(properties[i]);
        const char *attributes = property_getAttributes(properties[i]);
        if (name && attributes) [out addObject:@{@"name":@(name),@"attributes":@(attributes)}];
    }
    free(properties);
    return out;
}
static NSDictionary *shape(id value) {
    if (!value) return @{@"class":@"nil"};
    NSMutableDictionary *out = [@{@"class":NSStringFromClass([value class])} mutableCopy];
    if ([value isKindOfClass:[NSDictionary class]] || [value isKindOfClass:[NSArray class]] ||
        [value isKindOfClass:[NSSet class]]) {
        out[@"count"] = @([value count]);
        NSArray *items = [value isKindOfClass:[NSDictionary class]] ? [value allValues] :
            ([value isKindOfClass:[NSSet class]] ? [value allObjects] : value);
        NSMutableSet *classes = [NSMutableSet set];
        for (id item in items) [classes addObject:NSStringFromClass([item class])];
        out[@"elementClasses"] = [[classes allObjects] sortedArrayUsingSelector:@selector(compare:)];
    }
    return out;
}
int main(int argc, const char **argv) {
    @autoreleasepool {
        if ((argc != 3 && argc != 4) || getuid() == 0 || geteuid() == 0) return 1;
        BOOL exporting = argc == 4 && strcmp(argv[1],"export") == 0;
        if (argc == 4 && !exporting) return 1;
        BOOL verifying = argc == 3 && strcmp(argv[1],"verify") == 0;
        BOOL subscriber = exporting || strcmp(argv[1],"subscriber") == 0;
        if (!verifying && !subscriber && strcmp(argv[1],"asset-set")) return 1;
        if (!strlen(argv[2]) || strlen(argv[2]) > 512) return 1;
        NSString *name = [NSString stringWithUTF8String:argv[2]];
        if (!name) return 1;
        char build[128] = {0}; size_t size = sizeof build;
        if (sysctlbyname("kern.osversion",build,&size,NULL,0) || !size ||
            size > sizeof build || build[size-1] || strcmp(build,"26B118")) return 2;
        if (!dlopen("/System/Library/PrivateFrameworks/UnifiedAssetFramework.framework/UnifiedAssetFramework",RTLD_LOCAL|RTLD_NOW)) return 2;
        if (verifying) {
            Class subscription = objc_lookUpClass("UAFAssetSetSubscription");
            if (!subscription || ![subscription supportsSecureCoding]) return 2;
            NSMutableData *data = [NSMutableData data];
            unsigned char buffer[4096];
            size_t count;
            while ((count = fread(buffer,1,sizeof buffer,stdin)) > 0) {
                if (data.length + count > 1048576) return 2;
                [data appendBytes:buffer length:count];
            }
            if (ferror(stdin) || !data.length) return 2;
            @try {
                NSError *error = nil;
                NSSet *classes = [NSSet setWithArray:@[subscription,[NSString class],[NSDictionary class],
                    [NSArray class],[NSNumber class],[NSDate class],[NSNull class],[NSData class],[NSSet class]]];
                id restored = [NSKeyedUnarchiver unarchivedObjectOfClasses:classes fromData:data error:&error];
                if (!restored || error) return 2;
                NSString *failure = nil;
                NSArray *decoded = decodeSubscriptions(@[restored], &failure);
                if (decoded.count != 1 || ![decoded[0][@"name"] isEqual:name]) return 2;
                NSData *output = [NSJSONSerialization dataWithJSONObject:decoded[0] options:0 error:&error];
                if (!output || error) return 2;
                fwrite(output.bytes,1,output.length,stdout);
                return 0;
            } @catch (NSException *exception) {
                (void)exception;
                return 2;
            }
        }
        Class cls = objc_lookUpClass("UAFAssetSetManager");
        if (!cls || !matches(class_getClassMethod(cls,@selector(sharedManager)),"@16@0:8")) return 2;
        SEL sel = subscriber ? @selector(subscriptionsForSubscriber:) : @selector(subscribedUsagesForAssetSet:);
        if (!matches(class_getInstanceMethod(cls,sel),"@24@0:8@16")) return 2;
        id manager = [cls sharedManager];
        if (!manager || !matches(class_getInstanceMethod(object_getClass(manager),sel),"@24@0:8@16")) return 2;
        id result = subscriber ? [manager subscriptionsForSubscriber:name] : [manager subscribedUsagesForAssetSet:name];
        NSString *failure = nil;
        NSArray *decoded = subscriber ? decodeSubscriptions(result, &failure) :
            ([result isKindOfClass:[NSArray class]] && [NSJSONSerialization isValidJSONObject:result] ? result : nil);
        if (exporting) {
            if (!decoded || !strlen(argv[3]) || strlen(argv[3]) > 512) return 2;
            NSString *target = [NSString stringWithUTF8String:argv[3]];
            NSUInteger found = NSNotFound;
            for (NSUInteger i=0;i<decoded.count;i++) {
                if ([decoded[i][@"name"] isEqual:target]) {
                    if (found != NSNotFound) return 2;
                    found = i;
                }
            }
            if (found == NSNotFound) return 2;
            id item = result[found];
            if (![archiveEvidence(@[item])[@"passed"] isEqual:@1]) return 2;
            NSError *error = nil;
            NSData *data = [NSKeyedArchiver archivedDataWithRootObject:item requiringSecureCoding:YES error:&error];
            if (!data || error || !data.length || data.length > 1048576) return 2;
            NSSet *classes = [NSSet setWithArray:@[[item class],[NSString class],[NSDictionary class],
                [NSArray class],[NSNumber class],[NSDate class],[NSNull class],[NSData class],[NSSet class]]];
            id restored = [NSKeyedUnarchiver unarchivedObjectOfClasses:classes fromData:data error:&error];
            if (!restored || error || ![decodeSubscriptions(@[restored], &failure) isEqual:@[decoded[found]]]) return 2;
            NSData *output = [NSJSONSerialization dataWithJSONObject:@{@"configuration":decoded[found],
                @"archive":[data base64EncodedStringWithOptions:0]} options:0 error:&error];
            if (!output || error) return 2;
            fwrite(output.bytes,1,output.length,stdout);
            return 0;
        }
        NSData *json = [NSJSONSerialization dataWithJSONObject:@{@"schemaVersion":@1,@"build":@"26B118",
            @"scope":@(argv[1]),@"name":name,@"shape":shape(result),@"archiveEvidence":subscriber && decoded ? archiveEvidence(result) : @{},@"decoded":decoded ? (id)decoded : [NSNull null],@"decodeFailure":failure ?: (decoded ? (id)[NSNull null] : @"unsupported-usage-result"),@"subscriptionProperties":subscriber ? subscriptionContracts() : @[],@"executionAuthorized":@NO}
            options:NSJSONWritingSortedKeys error:NULL];
        if (!json) return 2;
        fwrite(json.bytes,1,json.length,stdout); fputc('\n',stdout);
        return decoded ? 0 : 2;
    }
}
