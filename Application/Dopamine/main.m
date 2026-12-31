//
//  main.m
//  Dopamine
//
//  Created by Lars Fröder on 23.09.23.
//

#import <UIKit/UIKit.h>
#import <dlfcn.h>
#import <mach-o/loader.h>
#import "DOAppDelegate.h"
#import <libroothider/log.h>

#import "DOEnvironmentManager.h"
#import "DOJailbreaker.h"
#import <libjailbreak/info.h>

typedef struct {
    uint64_t kernelSlide;
    uint64_t kernelBase;
} DOKRWSelfTestInfo;

int DORunTerminusJBSelfTest(void) {
    int result = 1;
    @autoreleasepool {
        setenv("NO_PASSWORD_PROMPT", "1", 1);
        printf("[jbselftest] supported=%d\n",
               [[DOEnvironmentManager sharedManager] isSupported]);
        fflush(stdout);
        DOJailbreaker *jb = [DOJailbreaker new];
        NSError *err = nil;
        BOOL didRemove = NO;
        BOOL showLogs = NO;
        [jb runWithError:&err didRemoveJailbreak:&didRemove showLogs:&showLogs];
        printf("[jbselftest] result=%s\n", err.localizedDescription.UTF8String ?: "ok");
        fflush(stdout);
        if (err) return result;
        if (getenv("DOPAMINE_TERMINUS_JB_SELFTEST_FINALIZE")) {
            printf("[jbselftest] finalize=triggered\n");
            fflush(stdout);
            [jb finalize];
        }
        result = 0;
    }
    return result;
}

int main(int argc, char * argv[]) {
    if (argc >= 3) {
        if (!strcmp(argv[1], "trollstore")) {
            if (!strcmp(argv[2], "delete-bootstrap")) {
                [[DOEnvironmentManager sharedManager] deleteBootstrap];
            }
/*
            else if (!strcmp(argv[2], "hide-jailbreak")) {
                [[DOEnvironmentManager sharedManager] setJailbreakHidden:YES];
            }
*/
            return 0;
        }
    }
    
    if (argc >= 2) {
        // Legacy, called by Dopamine 1.x before initiating a jbupdate
        // As updating from 1.x to 2.x is unsupported, just initiate a device reboot
        if (!strcmp(argv[1], "prepare_jbupdate")) {
            [[DOEnvironmentManager sharedManager] reboot];
            return 0;
        }
        if (!strcmp(argv[1], "terminus-state")) {
            @autoreleasepool {
                DOEnvironmentManager *env = [DOEnvironmentManager sharedManager];
                BOOL jbrootAvailable = [[NSFileManager defaultManager] fileExistsAtPath:@"/var/jb/basebin/jbctl"];
                if (!jbrootAvailable && gSystemInfo.jailbreakInfo.rootPath) {
                    NSString *jbctlPath = [NSString stringWithFormat:@"%s/basebin/jbctl", gSystemInfo.jailbreakInfo.rootPath];
                    jbrootAvailable = [[NSFileManager defaultManager] fileExistsAtPath:jbctlPath];
                }
                printf("[state] jailbroken=%d version=%s bootstrapped=%d root=%s jbroot=%d\n",
                       [env isJailbroken],
                       [env jailbrokenVersion].UTF8String ?: "(null)",
                       [env isBootstrapped],
                       gSystemInfo.jailbreakInfo.rootPath ?: "(null)",
                       jbrootAvailable);
                fflush(stdout);
            }
            return 0;
        }
        if (!strcmp(argv[1], "terminus-selftest")) {
            @autoreleasepool {
                NSString *frameworkPath = [[NSBundle mainBundle].bundlePath
                    stringByAppendingPathComponent:@"Frameworks/Terminus.framework/Terminus"];
                void *handle = dlopen(frameworkPath.fileSystemRepresentation, RTLD_NOW);
                if (!handle) {
                    printf("[selftest] dlopen failed: %s\n", dlerror());
                    return 1;
                }
                int (*exploit_init)(const char *) = dlsym(handle, "exploit_init");
                int (*exploit_deinit)(void) = dlsym(handle, "exploit_deinit");
                int (*krw_kreadbuf)(uint64_t, void *, size_t) = dlsym(handle, "krw_kreadbuf");
                int (*krw_init)(void (^)(NSString *)) = dlsym(handle, "krw_init");
                DOKRWSelfTestInfo (*krw_info)(void) = dlsym(handle, "krw_info");
                NSString *(*krw_last_error)(void) = dlsym(handle, "krw_last_error");
                void (*krw_deinit)(void) = dlsym(handle, "krw_deinit");
                (void)krw_init;
                (void)krw_last_error;
                (void)krw_deinit;
                if (!exploit_init || !exploit_deinit || !krw_kreadbuf || !krw_info) {
                    printf("[selftest] missing symbols\n");
                    return 1;
                }
                int status = exploit_init("default");
                printf("[selftest] exploit_init=%d\n", status);
                if (status != 0) return 1;
                DOKRWSelfTestInfo info = krw_info();
                uint32_t magic = 0;
                int readStatus = krw_kreadbuf(info.kernelBase, &magic, sizeof(magic));
                printf("[selftest] slide=%#llx base=%#llx read=%d magic=%#x\n",
                       info.kernelSlide, info.kernelBase, readStatus, magic);
                int deinitStatus = exploit_deinit();
                printf("[selftest] exploit_deinit=%d\n", deinitStatus);
                return (readStatus == 0 && magic == MH_MAGIC_64 && deinitStatus == 0) ? 0 : 1;
            }
        }
        if (!strcmp(argv[1], "terminus-jb-selftest")) {
            setenv("DOPAMINE_TERMINUS_JB_SELFTEST", "1", 1);
            if (argc >= 3 && !strcmp(argv[2], "finalize")) {
                setenv("DOPAMINE_TERMINUS_JB_SELFTEST_FINALIZE", "1", 1);
            }
        }
    }
    
// Make Dopamine's <Documents> directory visible in the Files app.
NSString* documentsPath = [@(getenv("HOME")) stringByAppendingPathComponent:@"Documents"];
[@"" writeToFile:[documentsPath stringByAppendingPathComponent:@".keep"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
#ifdef ENABLE_LOGS
if(@available(iOS 17.0.1, *)) {
    JBLogSetLogDir([documentsPath stringByAppendingPathComponent:@"logs"].fileSystemRepresentation);
}
#endif
    
    if ([DOEnvironmentManager sharedManager].isJailbroken) {
        setenv("PATH", "/sbin:/bin:/usr/sbin:/usr/bin:/rootfs/sbin:/rootfs/bin:/rootfs/usr/sbin:/rootfs/usr/bin", 1);
        setenv("TERM", "xterm-256color", 1);
    }
    
    NSString * appDelegateClassName;
    @autoreleasepool {
        // Setup code that might create autoreleased objects goes here.
        appDelegateClassName = NSStringFromClass([DOAppDelegate class]);
    }
    return UIApplicationMain(argc, argv, nil, appDelegateClassName);
}
