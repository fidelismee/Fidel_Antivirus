#include "cli.h"
#include <iostream>

int main(int argc, char* argv[]) {
    fidel_av::CLI cli;
    
    if (!cli.parse_arguments(argc, argv)) {
        return 1;
    }
    
    return cli.execute();
}
