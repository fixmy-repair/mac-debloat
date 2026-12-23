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
        if (argc != 3 || getuid() == 0 || geteuid() == 0) return 1;
        BOOL subscriber = strcmp(argv[1],"subscriber") == 0;
        if (!subscriber && strcmp(argv[1],"asset-set")) return 1;
        if (!strlen(argv[2]) || strlen(argv[2]) > 512) return 1;
        NSString *name = [NSString stringWithUTF8String:argv[2]];
        if (!name) return 1;
        char build[128] = {0}; size_t size = sizeof build;
        if (sysctlbyname("kern.osversion",build,&size,NULL,0) || !size ||
            size > sizeof build || build[size-1] || strcmp(build,"26B118")) return 2;
        if (!dlopen("/System/Library/PrivateFrameworks/UnifiedAssetFramework.framework/UnifiedAssetFramework",RTLD_LOCAL|RTLD_NOW)) return 2;
        Class cls = objc_lookUpClass("UAFAssetSetManager");
        if (!cls || !matches(class_getClassMethod(cls,@selector(sharedManager)),"@16@0:8")) return 2;
        SEL sel = subscriber ? @selector(subscriptionsForSubscriber:) : @selector(subscribedUsagesForAssetSet:);
        if (!matches(class_getInstanceMethod(cls,sel),"@24@0:8@16")) return 2;
        id manager = [cls sharedManager];
        if (!manager || !matches(class_getInstanceMethod(object_getClass(manager),sel),"@24@0:8@16")) return 2;
        id result = subscriber ? [manager subscriptionsForSubscriber:name] : [manager subscribedUsagesForAssetSet:name];
        NSData *json = [NSJSONSerialization dataWithJSONObject:@{@"schemaVersion":@1,@"build":@"26B118",
            @"scope":@(argv[1]),@"name":name,@"shape":shape(result),@"subscriptionProperties":subscriber ? subscriptionContracts() : @[],@"executionAuthorized":@NO}
            options:NSJSONWritingSortedKeys error:NULL];
        if (!json) return 2;
        fwrite(json.bytes,1,json.length,stdout); fputc('\n',stdout);
        return result ? 0 : 2;
    }
}
